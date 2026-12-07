"""Read and grade a frozen, implementation-independent evidence handoff."""

import hashlib
import json
import re
import unicodedata
from collections import Counter, defaultdict
from decimal import Decimal, DecimalException
from pathlib import Path


REFERENCE_FILES = ('design.json', 'works.jsonl', 'questions.jsonl', 'reference.jsonl')
DIGEST = re.compile(r'[0-9a-f]{64}')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'duplicate JSON key {key!r}')
        result[key] = value
    return result


def load_json(data):
    return json.loads(data, object_pairs_hook=unique, parse_constant=invalid_number)


def invalid_number(token):
    raise ValueError(f'non-finite JSON number {token}')


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False,
                       separators=(',', ':')) + '\n').encode()


def write(path, value):
    Path(path).write_bytes(encoded(value))


def indexed(rows):
    result = {}
    for row in rows:
        key = row['id']
        if not isinstance(key, str) or not key or key in result:
            raise ValueError(f'invalid or duplicate identifier {key!r}')
        result[key] = row
    return result


class Reference:
    def __init__(self, path, pin, split='all'):
        self.split = split
        self.path = Path(path)
        content = (self.path / 'lock.json').read_bytes()
        if not DIGEST.fullmatch(pin) or digest(content) != pin:
            raise ValueError('reference lock differs from the independent pin')
        self.pin = pin
        lock = load_json(content)
        if set(lock) != set(REFERENCE_FILES):
            raise ValueError('unexpected reference file inventory')
        files = {}
        self.reference_digest = lock['reference.jsonl']
        for name in REFERENCE_FILES[:-1]:
            data = (self.path / name).read_bytes()
            if digest(data) != lock[name]:
                raise ValueError(f'reference file differs from its pin: {name}')
            files[name] = data
        self.design = load_json(files['design.json'])
        self.works, self.questions = (
            indexed(load_json(line) for line in files[name].splitlines())
            for name in ('works.jsonl', 'questions.jsonl')
        )
        if not self.works or not self.questions:
            raise ValueError('empty work or question inventory')
        families = {}
        for work in self.works.values():
            if not DIGEST.fullmatch(work['sha256']) or not 0 < work['bytes'] <= 16 * 1024**2:
                raise ValueError(f'invalid source digest or size: {work["id"]}')
            if families.setdefault(work['family'], work['split']) != work['split']:
                raise ValueError('source family spans development and qualification')
        for qid, question in self.questions.items():
            if question['work'] not in self.works:
                raise ValueError(f'missing source: {qid}')

        self.all_questions = set(self.questions)
        study_path = self.path / 'study.json'
        self.methods = {}
        self.study_digest = None
        if study_path.exists():
            data = study_path.read_bytes()
            study = load_json(data)
            if study['reference_pin'] != pin or not study['work_methods'].keys() <= self.works.keys():
                raise ValueError('study annotations belong to different sources')
            self.study_digest = digest(data)
            self.methods = study['work_methods']
        if split != 'all':
            self.works = {k: w for k, w in self.works.items() if w['split'] == split}
            self.questions = {k: q for k, q in self.questions.items() if q['work'] in self.works}
            if not self.works or not self.questions:
                raise ValueError('requested split has no works or questions')

    def dimensions(self, work):
        for name in ('split', 'field', 'language', 'form', 'topic'):
            yield name, work[name]
        yield 'method', self.methods.get(work['id'], {}).get('method', 'uncoded')
        # A work can count for more than one country. Affiliations describe
        # author institutions and do not identify the study population.
        for country in sorted(set(work.get('countries') or ['unknown'])):
            yield 'country_of_affiliation', country

    def read_key(self):
        # Only the grader opens this file. Building and reading the archive work
        # with just the public evidence, question file, and the locked key digest.
        data = (self.path / 'reference.jsonl').read_bytes()
        if digest(data) != self.reference_digest:
            raise ValueError('reference answers differ from their pin')
        key = indexed(load_json(line) for line in data.splitlines())
        if self.all_questions != key.keys():
            raise ValueError('incomplete reference key')
        for qid, entry in key.items():
            if not entry['alternatives'] or not all('value' in a and isinstance(a['evidence'], list)
                                                     for a in entry['alternatives']):
                raise ValueError(f'incomplete reference answer: {qid}')
        return {qid: key[qid] for qid in self.questions}


def normalized(text):
    return ' '.join(unicodedata.normalize('NFC', text).casefold().split())


def agrees(given, wanted, key):
    if 'relative_tolerance' in key:
        try:
            actual, expected = Decimal(str(given)), Decimal(str(wanted))
            if not actual.is_finite():
                return False
            tolerance = max(Decimal(key['absolute_tolerance']),
                            Decimal(key['relative_tolerance']) * abs(expected))
            return abs(actual - expected) <= tolerance
        except DecimalException:
            return False
    if wanted is None or given is None:
        return wanted is given
    return isinstance(given, str) and isinstance(wanted, str) and normalized(given) == normalized(wanted)


def outcome(answer, work, question, key):
    if answer is None:
        return 'not_submitted'
    if answer.get('source_sha256') != work['sha256']:
        return 'wrong_source'
    state = answer.get('status')
    if state in ('unmapped', 'timeout', 'execution_error', 'unrecoverable_evidence'):
        return state
    value = answer.get('value')
    evidence = answer.get('evidence')
    if (state not in ('answered', 'unanswerable') or 'value' not in answer
            or (value is None) != (state == 'unanswerable')
            or not isinstance(evidence, list) or not all(isinstance(e, str) for e in evidence)
            or len(evidence) != len(set(evidence))):
        return 'invalid_submission'
    alternatives = key['alternatives']
    matches = [a for a in alternatives if agrees(value, a['value'], key)]
    if matches:
        if not any(set(a['evidence']) == set(evidence) for a in matches):
            return 'evidence_mismatch'
        if value is not None and not evidence:
            return 'reference_without_support'
        return 'justified_abstention' if value is None else 'correct'
    if state == 'unanswerable':
        return 'incorrect_abstention'
    if all(a['value'] is None for a in alternatives):
        return 'unsupported_assertion'
    if (isinstance(value, str) and normalized(value) in ('yes', 'no')
            and any(a['value'] in ('yes', 'no') for a in alternatives)):
        return 'incorrect_acceptance' if normalized(value) == 'yes' else 'incorrect_rejection'
    # A different free-text paraphrase needs adjudication; do not score it as false.
    return 'needs_adjudication' if question['kind'] in ('paper-question', 'source-reading') else 'wrong_answer'


def grade(reference, submission, available=None):
    if submission.get('reference_pin') != reference.pin or submission.get('split', 'all') != reference.split:
        raise ValueError('submission belongs to a different reference corpus')
    key = reference.read_key()
    answers = indexed(submission['answers'])
    if not answers.keys() <= reference.questions.keys():
        raise ValueError('submission contains an unknown question')
    groups = defaultdict(lambda: defaultdict(Counter))
    details = {}
    evidence_problems = {}
    totals = Counter()
    for qid, question in reference.questions.items():
        work = reference.works[question['work']]
        answer = answers.get(qid)
        result = outcome(answer, work, question, key[qid])
        if (question['kind'] == 'paper-question' and answer is not None
                and answer.get('status') in ('answered', 'unanswerable')
                and answer.get('evidence') and result not in ('wrong_source', 'invalid_submission')):
            if available is None or work['id'] not in available:
                evidence_problems[qid] = 'source_evidence_unverified'
            elif set(answer['evidence']) - available[work['id']][0]:
                evidence_problems[qid] = 'unrecoverable_evidence'
            if qid in evidence_problems and result in ('correct', 'justified_abstention'):
                result = evidence_problems[qid]
        totals[result] += 1
        details[qid] = result
        for dimension, label in reference.dimensions(work):
            groups[dimension][label][result] += 1
        groups['task'][question['kind']][result] += 1
        groups['reference_basis'][key[qid]['basis']][result] += 1
    correct = totals['correct'] + totals['justified_abstention']
    disagreement = {}
    for qid, entry in key.items():
        alternatives = {a['value'] for a in entry['alternatives']}
        reasons = []
        if None in alternatives and len(alternatives) > 1:
            reasons.append('answerability')
        if {'yes', 'no'} <= alternatives:
            reasons.append('polarity')
        if reasons:
            disagreement[qid] = reasons
    holdings = defaultdict(lambda: defaultdict(Counter))
    queried = {q['work'] for q in reference.questions.values()}
    for work in reference.works.values():
        for dimension, label in reference.dimensions(work):
            holdings[dimension][label]['works'] += 1
            holdings[dimension][label]['works_with_questions'] += int(work['id'] in queried)
    return dict(reference_pin=reference.pin, split=reference.split, study_sha256=reference.study_digest,
                works=len(reference.works), works_with_questions=len(queried), holdings=holdings,
                reference_disagreements=disagreement, paper_evidence_problems=evidence_problems, total=len(details), correct=correct,
                all_questions_passed=correct == len(details), outcomes=totals,
                by_group=groups, by_question=details)


def paper_evidence(reference, available):
    key = reference.read_key()
    missing = {}
    needs_figures = []
    counts = Counter()
    for qid, q in reference.questions.items():
        if q['kind'] != 'paper-question':
            continue
        required = [set(a['evidence']) for a in key[qid]['alternatives'] if a['evidence']]
        if not required:
            counts['no_locators_in_key'] += 1
            continue
        text, figures = available[q['work']]
        if any(ev & figures for ev in required):
            needs_figures.append(qid)
        absent = [sorted(ev - text) for ev in required]
        if all(not gaps for gaps in absent):
            counts['all_cited_passages_present'] += 1
        else:
            missing[qid] = absent
            label = 'some_alternatives_preserved' if any(not gaps for gaps in absent) else 'no_complete_evidence_set'
            counts[label] += 1
    return dict(question_counts=counts, missing_by_question=missing,
                questions_citing_unarchived_figures_or_tables=needs_figures)
