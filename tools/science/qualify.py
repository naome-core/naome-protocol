#!/usr/bin/env python3
"""Build and verify a frozen scientific archive without exposing reference answers to the reader."""

import argparse
import json
import sys
import subprocess
import platform
import tempfile
import time
from pathlib import Path

from archive import build, paper_passages, verify
from audit import audit_published
from diagnostics import diagnose
from reference import Reference, digest, grade, load_json, paper_evidence, write
from sources import hydrate
from readings import exchange_readings


REFERENCE = Path(__file__).resolve().parents[2] / 'tests/fixtures/science'
PUBLIC_PIN = '67924300949f1b026389da7fd8dbd49c420ef4d54eacb73bf749a6103539046a'


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Run from the checkout with Python 3.9+ and curl. Keep source bytes and archives local.
  python3 tools/science/qualify.py audit-published
  python3 tools/science/qualify.py hydrate SOURCES
  python3 tools/science/qualify.py build NAO SOURCES ARCHIVE
  python3 tools/science/qualify.py verify NAO ARCHIVE OUTPUT --expected-head HEAD
  python3 tools/science/qualify.py grade OUTPUT/submission.json ANOTHER_REPORT.json
  python3 tools/science/qualify.py handoff-readings NAO ARCHIVE OUTPUT/submission.json METHOD.json READINGS --expected-head HEAD
For a local text reader, see tools/science/read_paper.py --help and pass it to verify --reader.
The handoff records supplied answers as derivations. Recoverability of a citation and the
scientific assessment of its content are separate checks.
Use the head returned by build. Use --split before each subcommand for separate development
and public-qualification archives. The same reference lock is used for both. Supply a
separate frozen reference and --pin for a private examination. Exit 0 means the command
succeeded, 1 means verification or acquisition was incomplete, and verify/grade return
2 when one or more scientific questions did not pass. See report.json for denominators,
reference disagreement, missing passages, source coverage and timings.""")
    parser.add_argument('--reference', type=Path, default=REFERENCE, help='Directory with the frozen reference files')
    parser.add_argument('--pin', default=PUBLIC_PIN, help='Independently recorded SHA-256 of lock.json')
    parser.add_argument('--split', choices=['all', 'development', 'public-qualification'], default='all',
                        help='Limit the archive, questions and grading denominator to this source-family split')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('audit-published', help='Check source questions, alternatives, evidence and certified values against the original publishers')
    sources = commands.add_parser('hydrate', help='Recover and verify pinned source files into a local cache (requires curl)')
    sources.add_argument('sources', type=Path)
    build_cmd = commands.add_parser('build', help='Create one new archive from a verified SHA-256 source directory')
    build_cmd.add_argument('binary', type=Path)
    build_cmd.add_argument('sources', type=Path)
    build_cmd.add_argument('archive', type=Path)
    check = commands.add_parser('verify', help='Transfer the full archive to a clean recipient, recover and grade it')
    check.add_argument('binary', type=Path)
    check.add_argument('archive', type=Path)
    check.add_argument('output', type=Path, help='New directory for machine-readable results')
    check.add_argument('--scratch', type=Path, help='Parent directory for the disposable recipient archive')
    check.add_argument('--expected-head', required=True, help='Snapshot ID retained independently at archive construction')
    check.add_argument('--reader', type=Path, help='Executable for paper and source-reading questions. '
                       'Reads a JSON object with question, work and source_path on stdin. Emits one JSON '
                       'answer with status, value and evidence. Use answered or unanswerable with page '
                       'selectors (pdf-page:N, one-based) or SHA-256 of exact QASPER evidence paragraphs.')
    handoff = commands.add_parser('handoff-readings', help='Transfer reported text answers and cited sources to a fresh archive (PDFs require pypdfium2)')
    handoff.add_argument('binary', type=Path)
    handoff.add_argument('archive', type=Path)
    handoff.add_argument('submission', type=Path)
    handoff.add_argument('method', type=Path, help='JSON object describing the reported reading method')
    handoff.add_argument('output', type=Path, help='New directory for readings.sqlite and the custody receipt')
    handoff.add_argument('--expected-head', required=True)
    score = commands.add_parser('grade', help='Grade source-bound answers from an independent scientific reader')
    score.add_argument('submission', type=Path)
    score.add_argument('report', type=Path)
    score.add_argument('--sources', type=Path, help='Local verified source bytes for checking submitted paper evidence. '
                       'Cited paper answers require recoverable passages to earn credit.')
    args = parser.parse_args()
    started = time.monotonic()
    reference = Reference(args.reference, args.pin, args.split)
    if args.command == 'audit-published':
        result = audit_published(reference)
        print(json.dumps(result))
        return 1 if result['mismatches'] else 0
    if args.command == 'hydrate':
        acquisition = hydrate(reference, args.sources)
        print(json.dumps(acquisition))
        return 1 if acquisition['unavailable'] else 0
    if args.command == 'build':
        print(json.dumps(build(args.binary, reference, args.sources, args.archive)))
        return 0
    if args.command == 'handoff-readings':
        receipt = exchange_readings(args.binary, reference, args.archive, load_json(args.submission.read_bytes()),
                                    load_json(args.method.read_bytes()), args.output, args.expected_head)
        print(json.dumps({k: v for k, v in receipt.items() if k != 'records'}))
        return 2 if receipt['unresolved_citations'] else 0
    if args.command == 'grade':
        if args.report.exists():
            parser.error('report path already exists')
        submission = load_json(args.submission.read_bytes())
        available = None
        if args.sources:
            available = {}
            for work in reference.works.values():
                if work['form'] == 'structured-paper-text':
                    path = args.sources / work['sha256']
                    if path.stat().st_size != work['bytes'] or digest(path.read_bytes()) != work['sha256']:
                        raise ValueError(f'paper bytes differ from the frozen source: {work["id"]}')
                    available[work['id']] = paper_passages(path)
        result = grade(reference, submission, available)
        result['diagnostics'] = diagnose(reference, submission, result['by_question'], available)
        write(args.report, result)
    else:
        args.output.mkdir(parents=True, exist_ok=False)
        with tempfile.TemporaryDirectory(dir=args.scratch) as work:
            reader = args.reader.resolve(strict=True) if args.reader else None
            submission, transport, available = verify(args.binary, reference, args.archive, Path(work),
                                                       args.expected_head, reader)
        write(args.output / 'submission.json', submission)
        result = grade(reference, submission, available)
        result['diagnostics'] = diagnose(reference, submission, result['by_question'], available)
        result['handoff'] = transport
        result['paper_evidence'] = paper_evidence(reference, available)
        result['runtime'] = dict(binary_sha256=digest(args.binary.read_bytes()), system=platform.platform(),
                                 machine=platform.machine(), python=platform.python_version())
        if reader:
            result['runtime']['reader_sha256'] = digest(reader.read_bytes())
        result['verification_seconds'] = round(time.monotonic()-started, 3)
        write(args.output / 'report.json', result)
    print(json.dumps({k:v for k,v in result.items() if k not in ('by_question', 'by_group', 'holdings', 'diagnostics', 'paper_evidence', 'paper_evidence_problems', 'reference_disagreements')}))
    return 0 if result['all_questions_passed'] else 2


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(json.dumps({'status': 'verification_incomplete', 'detail': str(error)}), file=sys.stderr)
        sys.exit(1)
