"""Offline release controls. Use NAO_BINARY to exercise the built public CLI."""

import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from archive import Archive, build, verify
from diagnostics import diagnose
from read_paper import bind, excerpts
from readings import exchange_readings
from qualify import PUBLIC_PIN, REFERENCE
from reference import Reference, digest, encoded, grade, outcome, paper_evidence, write
from sources import measurements


class ScientificControls(unittest.TestCase):
    def test_published_key_and_study_splits(self):
        full = Reference(REFERENCE, PUBLIC_PIN)
        self.assertEqual(full.questions.keys(), full.read_key().keys())
        self.assertTrue(full.methods)
        dev = Reference(REFERENCE, PUBLIC_PIN, 'development')
        holdout = Reference(REFERENCE, PUBLIC_PIN, 'public-qualification')
        self.assertTrue({w['family'] for w in dev.works.values()}.isdisjoint(
                        w['family'] for w in holdout.works.values()))
        self.assertEqual(dev.read_key().keys() | holdout.read_key().keys(), full.questions.keys())
        self.assertEqual(len(dev.works) + len(holdout.works), len(full.works))
        missing = grade(full, {'answers': [], 'reference_pin': full.pin})
        self.assertEqual(missing['outcomes'], {'not_submitted': len(full.questions)})
        self.assertFalse(missing['all_questions_passed'])
        with self.assertRaises(ValueError):
            grade(holdout, {'answers': [], 'reference_pin': full.pin, 'split': 'development'})

    def test_grading_failure_modes(self):
        work = {'sha256': 'source'}
        question = {'kind': 'paper-question'}
        key = {'alternatives': [{'value': 'yes', 'evidence': ['A']},
                                {'value': 'yes', 'evidence': ['B']}]}
        answer = dict(status='answered', value='YES', evidence=['B'], source_sha256='source')
        cases = [
            ({}, 'correct'), ({'value': 'no'}, 'incorrect_rejection'),
            ({'source_sha256': 'elsewhere'}, 'wrong_source'),
            ({'evidence': ['C']}, 'evidence_mismatch'), ({'evidence': ['A', 'B']}, 'evidence_mismatch'),
            ({'status': 'unanswerable', 'value': None}, 'incorrect_abstention'),
            ({'value': 'possibly'}, 'needs_adjudication'), ({'status': 'unmapped'}, 'unmapped'),
            ({'status': 'timeout'}, 'timeout'), ({'status': 'execution_error'}, 'execution_error'),
            ({'status': 'answered', 'value': None}, 'invalid_submission'),
        ]
        for change, expected in cases:
            with self.subTest(change=change):
                self.assertEqual(outcome(dict(answer, **change), work, question, key), expected)
        key['alternatives'] = [{'value': None, 'evidence': []}]
        self.assertEqual(outcome(answer, work, question, key), 'unsupported_assertion')
        abstain = dict(answer, status='unanswerable', value=None, evidence=[])
        self.assertEqual(outcome(abstain, work, question, key), 'justified_abstention')
        key['alternatives'] = [{'value': 'no', 'evidence': ['B']}]
        self.assertEqual(outcome(answer, work, question, key), 'incorrect_acceptance')
        key['alternatives'] = [{'value': 'yes', 'evidence': []}]
        self.assertEqual(outcome(dict(answer, evidence=[]), work, question, key), 'reference_without_support')

    def test_unlisted_readings_and_missing_paper_evidence(self):
        full = Reference(REFERENCE, PUBLIC_PIN)
        key = full.read_key()
        question = next(q for q in full.questions.values() if q['kind'] == 'source-reading'
                        and key[q['id']]['alternatives'][0]['value'] == 'yes')
        work = full.works[question['work']]
        entry = key[question['id']]
        row = dict(status='answered', value='sim', source_sha256=work['sha256'],
                   evidence=entry['alternatives'][0]['evidence'])
        self.assertEqual(outcome(row, work, question, entry), 'needs_adjudication')
        q = next(q for q in full.questions.values() if q['kind'] == 'paper-question'
                 and any(a['value'] and a['evidence'] for a in key[q['id']]['alternatives']))
        a = next(a for a in key[q['id']]['alternatives'] if a['value'] and a['evidence'])
        row = dict(id=q['id'], status='answered', value=a['value'], evidence=list(set(a['evidence'])),
                   source_sha256=full.works[q['work']]['sha256'])
        submission = dict(reference_pin=full.pin, answers=[row])
        for available, expected in [(None, 'source_evidence_unverified'),
                                    ({q['work']: (set(), set())}, 'unrecoverable_evidence'),
                                    ({q['work']: (set(a['evidence']), set())}, 'correct')]:
            self.assertEqual(grade(full, submission, available)['by_question'][q['id']], expected)

    def test_reader_binds_only_selected_evidence(self):
        sections = [('A', 'An orchard on a steep slope.'), ('B', 'Four nesting sites along the river.')]
        selected, complete = excerpts(sections, 'How many nesting sites?')
        self.assertTrue(complete)
        result = bind(dict(status='answered', value='four', evidence=[2]), selected, complete)
        self.assertEqual(result['evidence'], ['B'])
        with self.assertRaisesRegex(ValueError, 'unavailable excerpt'):
            bind(dict(status='answered', value='four', evidence=[3]), selected, complete)
        abstention = dict(status='unanswerable', value=None, evidence=[])
        self.assertEqual(bind(abstention, selected, False)['status'], 'unmapped')
        self.assertEqual(bind(abstention, selected, True)['status'], 'unanswerable')

    def test_reading_handoff_preserves_unsupported_citations_and_work_binding(self):
        binary = os.environ.get('NAO_BINARY')
        if not binary:
            self.skipTest('set NAO_BINARY to the candidate executable')
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            source = encoded(dict(title='Test', abstract='Four nesting sites.', full_text=[], figures_and_tables=[]))
            sha = digest(source)
            (path / sha).write_bytes(source)
            work = dict(id='w', sha256=sha, bytes=len(source), media='application/json', split='development')
            q = dict(id='q', work='w', kind='paper-question', question='How many sites?')
            ref = SimpleNamespace(works={'w': work}, questions={'q': q}, pin=digest(b'trial'), split='all')
            original = path / 'source-archive'
            info = build(binary, ref, path, original)
            answer = dict(id='q', status='answered', value='four', evidence=['unavailable'], source_sha256=sha)
            submission = dict(reference_pin=ref.pin, answers=[answer])
            method = dict(reader='test observer')
            report = exchange_readings(binary, ref, original, submission, method, path / 'recipient', info['head'])
            self.assertEqual(report['unresolved_citations'], {'q': ['unavailable']})
            reader = Archive(binary, path / 'recipient' / 'readings.sqlite')
            record = reader.run('show', report['head'], report['records']['q'])
            self.assertEqual(record['kind'], 'derivation')
            self.assertEqual(record['fields'], answer)
            answer['source_sha256'] = 'another work'
            with self.assertRaisesRegex(ValueError, 'different source'):
                exchange_readings(binary, ref, original, submission, method, path / 'invalid', info['head'])
            self.assertFalse((path / 'invalid').exists())

    def test_diagnostics_preserve_alternative_evidence_and_reader_failures(self):
        questions = {k: {'kind': 'paper-question', 'work': 'paper'} for k in ('a', 'b', 'c')}
        key = {qid: {'alternatives': [{'value': 'yes', 'evidence': ['figure']}]} for qid in questions}
        key['b']['alternatives'].append({'value': None, 'evidence': []})
        key['c']['alternatives'].append({'value': 'no', 'evidence': ['passage']})
        ref = SimpleNamespace(questions=questions, read_key=lambda: key)
        submission = {'answers': [{'id': q, 'reader': 'no-scientific-reader-supplied'} for q in questions]}
        outcome = {q: 'unmapped' for q in questions}
        data = diagnose(ref, submission, outcome, {'paper': ({'passage'}, {'figure'})})
        self.assertEqual(data['paper_reference_blockers'], {'a': [['figure_or_table_bytes_absent']]})
        self.assertEqual(data['by_reader']['no-scientific-reader-supplied']['unmapped'], 3)
        self.assertEqual(data['paper_reference_recoverability']['at_least_one_recoverable_accepted_alternative'],
                         {'unmapped': 2})

    def test_published_decimal_precision(self):
        data = b'Certified value: 100.21\r\nData: Y\r\n---\r\n  0.010\r\n -1.02\r\n'
        self.assertEqual(measurements(data), b'y\n0.010\n-1.02\n')
        with self.assertRaises(ValueError):
            measurements(b'no observation table')

    def test_fresh_recipient_and_independent_grading(self):
        binary = os.environ.get('NAO_BINARY')
        if not binary:
            self.skipTest('set NAO_BINARY to the candidate executable')
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            source = b'y\n1\n3\n'
            h = digest(source)
            (path / h).write_bytes(source)
            work = dict(id='w', sha256=h, bytes=len(source), family='w', split='development',
                        media='text/csv', field='Test', language='en', topic='Test', form='measurement-series')
            question = dict(id='q', work='w', kind='recorded-direction', question='Did it increase?')
            for name, row in [('works', work), ('questions', question)]:
                (path / (name + '.jsonl')).write_bytes(encoded(row))
            key = encoded(dict(id='q', basis='Exact comparison', alternatives=[dict(value='yes', evidence=[h])]))
            write(path / 'design.json', {})
            lock = {n: digest((path / n).read_bytes()) for n in ('works.jsonl', 'questions.jsonl', 'design.json')}
            lock['reference.jsonl'] = digest(key)
            write(path / 'lock.json', lock)
            ref = Reference(path, digest((path / 'lock.json').read_bytes()))
            info = build(binary, ref, path, path / 'archive')
            scratch = path / 'recipient'
            scratch.mkdir()
            with self.assertRaisesRegex(ValueError, 'custody boundary'):
                verify(binary, ref, path / 'archive', scratch, 'other-head')
            submission, handoff, available = verify(binary, ref, path / 'archive', scratch, info['head'])
            self.assertEqual(handoff['verified_source_bytes'], len(source))
            # The sender and clean recipient finished without access to the key.
            (path / 'reference.jsonl').write_bytes(key)
            self.assertTrue(grade(ref, submission)['all_questions_passed'])
            self.assertEqual(paper_evidence(ref, available)['question_counts'], {})
            submission['answers'][0]['value'] = 'no'
            self.assertEqual(grade(ref, submission)['outcomes'], {'incorrect_rejection': 1})
            (path / 'reference.jsonl').write_bytes(key + b' ')
            with self.assertRaisesRegex(ValueError, 'reference answers'):
                grade(ref, submission)
            (path / h).write_bytes(b'y\n3\n1\n')
            with self.assertRaisesRegex(ValueError, 'source differs'):
                build(binary, ref, path, path / 'retry')
            self.assertFalse((path / 'retry').exists())


if __name__ == '__main__':
    unittest.main()
