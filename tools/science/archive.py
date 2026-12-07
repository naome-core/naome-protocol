"""Exercise the normal nao CLI across an independently pinned custody boundary."""

import csv
import math
import statistics
import subprocess
import tempfile
import time
from collections import defaultdict
from decimal import Decimal
from pathlib import Path

from reference import digest, encoded, load_json, write


class Archive:
    def __init__(self, binary, path):
        self.binary = str(Path(binary).resolve(strict=True))
        self.path = Path(path).resolve()

    def run(self, *args, data=None):
        proc = subprocess.run([self.binary, '--db', str(self.path), *map(str, args)],
                              input=encoded(data) if data is not None else None,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180)
        if proc.returncode:
            raise ValueError(f'{args[0]} failed: {proc.stderr.decode(errors="replace")[:1200]}')
        return load_json(proc.stdout)

    def put(self, kind, subject, fields, links=()):
        return self.run('put', '-', data=dict(kind=kind, subject=subject, scope='science-handoff',
                        fields=fields, inputs=[dict(role=r, target=t) for r, t in links]))


def work_fields(work):
    return {key: value for key, value in work.items() if key != 'split'}


def build(binary, reference, sources, destination):
    start = time.monotonic()
    destination = Path(destination).resolve()
    if destination.exists():
        raise ValueError(f'archive destination already exists: {destination}')
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        staging = Path(temp) / 'archive'
        staging.mkdir()
        archive = Archive(binary, staging / 'science.sqlite')
        works = {}
        for wid, work in reference.works.items():
            path = Path(sources) / work['sha256']
            if path.stat().st_size != work['bytes'] or digest(path.read_bytes()) != work['sha256']:
                raise ValueError(f'source differs from frozen bytes: {wid}')
            descriptor = archive.run('capture', path.resolve(), work['media'])
            works[wid] = archive.put('occurrence', wid, work_fields(work), [('payload', descriptor)])
        questions = []
        for qid, question in reference.questions.items():
            questions.append(archive.put('question', qid, question, [('work', works[question['work']])]))
        root = archive.put('manifest', 'Scientific handoff', {'reference_pin': reference.pin},
                           [('work', rid) for rid in works.values()] + [('question', q) for q in questions])
        head = archive.run('snapshot', 'Independent scientific sources', '--root', root)
        info = dict(reference_pin=reference.pin, head=head, root=root, works=len(works),
                    questions=len(questions), split=reference.split, build_seconds=round(time.monotonic()-start, 3))
        write(staging / 'receipt.json', info)
        staging.rename(destination)
    return info


def transfer(sender, receiver, head, directory, total_bytes):
    cursor = None
    seen = set()
    pages = 0
    page = directory / 'page.json'
    # The staging allowance includes packets, Merkle pages and membership indexes.
    allowance = 256 * 1024**2 + 3 * total_bytes
    while True:
        args = ('--after', cursor) if cursor is not None else ()
        sent = sender.run('export', head, page, '--limit', 128, *args)
        received = receiver.run('import', page, '--expected-head', head,
                                '--max-staged-bytes', allowance)
        pages += 1
        page.unlink()
        if (received['trust_basis'] != 'pinned-custody'
                or received['complete'] != sent['complete']
                or received['continuation'] != sent['continuation']):
            raise ValueError('receiver acknowledged a different evidence horizon')
        if received['complete']:
            return pages
        new = received['continuation']
        if not new or new in seen:
            raise ValueError('exchange cursor is empty or cyclic')
        seen.add(new)
        cursor = new


def targets(document, role):
    return [edge['target'] for edge in document['inputs'] if edge['role'] == role]


def direction(binary, series, question, work, directory):
    # This adapter only represents the exact first-to-last comparison of two
    # recorded values. It cannot certify a population trend or the sample mean.
    local = Archive(binary, directory / 'direction.sqlite')
    values = [Decimal(r['y']) for r in csv.DictReader(series.read_text().splitlines())]
    first, last = values[0], values[-1]
    power = max(0, -min(first.as_tuple().exponent, last.as_tuple().exponent))
    positions = [int(x.scaleb(power)) for x in (first, last)]
    unit = 'source-unit-times-10^-' + str(power)
    subject = question['work']
    descriptor = local.run('capture', series, work['media'])
    reading = local.put('occurrence', subject, {'unit': unit, 'positions': positions}, [('series', descriptor)])
    policy = local.run('put', '-', data=dict(kind='policy', subject=subject, scope='research-policy',
                                             fields={'keys': {}}, inputs=[]))
    claim = local.put('claim', subject, {'predicate': 'raw-change-above', 'unit': unit, 'threshold': 0})
    arg = local.put('argument', subject, {'method': 'recorded-difference'}, [('claim', claim), ('reading', reading)])
    horizon = local.run('snapshot', 'Recovered observations')
    assessment = local.run('assess', horizon, '-', data={'target': claim, 'policy': policy, 'arguments': [arg], 'budget': 1000})
    issued = local.run('snapshot', 'Assessment', '--parent', horizon)
    receipt = local.run('show', issued, assessment['id'])['fields']['original_transcript']
    replay = local.run('replay', assessment['id'], '--head', issued, '--require-match')
    if not replay['matches'] or reading not in receipt['dependencies']:
        raise ValueError('native answer does not replay against the cited observations')
    return {'supported': 'yes', 'refuted': 'no'}.get(receipt['result'])


def answer(binary, question, work, recovered, scratch, reader=None):
    row = {'id': question['id'], 'source_sha256': work['sha256']}
    if question['kind'] == 'number':
        values = [float(r['y']) for r in csv.DictReader(recovered.read_text().splitlines())]
        mean = statistics.mean(values)
        operation = question['operation']
        if operation == 'mean':
            value = mean
        elif operation == 'sd':
            value = statistics.stdev(values)
        elif operation == 'lag':
            numerator = math.fsum((a - mean) * (b - mean) for a, b in zip(values, values[1:]))
            value = numerator / math.fsum((a - mean)**2 for a in values)
        else:
            raise ValueError(f'unknown statistical operation {operation}')
        return dict(row, status='answered', value=str(value), evidence=[work['sha256']],
                    reader='independent-statistical-recipient')
    if question['kind'] == 'recorded-direction':
        with tempfile.TemporaryDirectory(dir=scratch) as temp:
            value = direction(binary, recovered, question, work, Path(temp))
        return dict(row, status='unanswerable' if value is None else 'answered', value=value,
                    evidence=[work['sha256']], reader='nao-assess-and-replay')
    if reader:
        request = dict(question=question, work=work_fields(work), source_path=str(recovered.resolve()))
        result = subprocess.run([str(reader)], input=encoded(request), capture_output=True,
                                cwd=scratch, timeout=180, check=True)
        payload = load_json(result.stdout)
        if not isinstance(payload, dict) or not payload.keys() <= {'status', 'value', 'evidence'}:
            raise ValueError('reader returned an invalid answer object')
        return dict(row, **payload, reader='external-reader')
    # Arbitrary paper QA requires a scientific reader. Returning an unsupported
    # mapping keeps this question in the denominator without inventing an answer.
    return dict(row, status='unmapped', reader='no-scientific-reader-supplied')


def paper_passages(path):
    doc = load_json(path.read_bytes())
    text = [doc['title'], doc['abstract']]
    for section in doc['full_text']:
        text.append(section['section_name'])
        text.extend(section['paragraphs'])
    captions = [figure['caption'] for figure in doc['figures_and_tables'] if figure['caption']]
    text.extend(captions)
    # QASPER annotations can select section headings, trimmed paragraphs, or a
    # marked figure/table. Captions are present; the referenced images are absent.
    passages = {digest(variant.encode()) for p in text if p for variant in (p, p.strip())}
    figures = {digest(('FLOAT SELECTED: ' + c).encode()) for c in captions}
    return passages, figures


def frozen_sender(binary, reference, archive_folder, expected_head):
    folder = Path(archive_folder)
    info = load_json((folder / 'receipt.json').read_bytes())
    if info.get('split', 'all') != reference.split or info['head'] != expected_head:
        raise ValueError('archive split or head differs from the requested custody boundary')
    if info['reference_pin'] != reference.pin:
        raise ValueError('archive and externally pinned reference differ')
    return Archive(binary, (folder / 'science.sqlite').resolve(strict=True)), info['root']


def inventory(receiver, reference, head, root_id):
    root = receiver.run('show', head, root_id)
    if root['kind'] != 'manifest' or root['fields'] != {'reference_pin': reference.pin}:
        raise ValueError('wrong scientific manifest at received head')
    works = {}
    for rid in targets(root, 'work'):
        doc = receiver.run('show', head, rid)
        wid = doc['subject']
        if wid in works or wid not in reference.works or doc['kind'] != 'occurrence':
            raise ValueError('unexpected or duplicate work at received head')
        if doc['fields'] != work_fields(reference.works[wid]):
            raise ValueError(f'received provenance differs: {wid}')
        descriptor, = targets(doc, 'payload')
        works[wid] = (rid, descriptor)
    if works.keys() != reference.works.keys():
        raise ValueError('incomplete received work inventory')
    questions = {}
    for rid in targets(root, 'question'):
        doc = receiver.run('show', head, rid)
        qid = doc['subject']
        q = reference.questions.get(qid)
        if (not q or qid in questions or doc['kind'] != 'question' or doc['fields'] != q
                or targets(doc, 'work') != [works[q['work']][0]]):
            raise ValueError('received question differs from the frozen source or work binding')
        questions[qid] = (rid, doc['fields'])
    if questions.keys() != reference.questions.keys():
        raise ValueError('incomplete received question inventory')
    return works, questions


def verify(binary, reference, archive_folder, scratch, expected_head, reader=None):
    start = time.monotonic()
    sender, root_id = frozen_sender(binary, reference, archive_folder, expected_head)
    head = expected_head
    total_bytes = sum(work['bytes'] for work in reference.works.values())
    receiver = Archive(binary, scratch / 'recipient.sqlite')
    pages = transfer(sender, receiver, head, scratch, total_bytes)
    transferred = time.monotonic()
    works, question_records = inventory(receiver, reference, head, root_id)
    questions = defaultdict(list)
    for _, question in question_records.values():
        questions[question['work']].append(question)
    recovered = scratch / 'recovered'
    answers = []
    available = {}
    decision_seconds = 0.0
    for wid, (_, descriptor) in works.items():
        work = reference.works[wid]
        receiver.run('recover', head, descriptor, recovered, '--bytes', work['bytes'])
        if recovered.stat().st_size != work['bytes'] or digest(recovered.read_bytes()) != work['sha256']:
            raise ValueError(f'received source bytes differ: {wid}')
        if work['form'] == 'structured-paper-text':
            available[wid] = paper_passages(recovered)
        when = time.monotonic()
        for question in questions[wid]:
            try:
                result = answer(binary, question, work, recovered, scratch, reader)
            except (subprocess.SubprocessError, KeyError, TypeError, ValueError, OSError) as exc:
                result = dict(id=question['id'], source_sha256=work['sha256'],
                              status='timeout' if isinstance(exc, subprocess.TimeoutExpired) else 'execution_error',
                              detail=str(exc))
            answers.append(result)
        decision_seconds += time.monotonic() - when
        recovered.unlink()
    end = time.monotonic()
    return {'reference_pin': reference.pin, 'split': reference.split, 'answers': answers}, dict(
        verified_works=len(works), source_families=len({w['family'] for w in reference.works.values()}),
        verified_source_bytes=total_bytes, verified_questions=len(question_records), exchange_pages=pages,
        head=head, exchange_seconds=round(transferred-start, 3),
        recovery_and_inspection_seconds=round(end-transferred-decision_seconds, 3),
        reader_seconds=round(decision_seconds, 3), offline_seconds=round(end-start, 3)), available
