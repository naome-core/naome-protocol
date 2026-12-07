"""Cross-check the frozen examination against the original published annotations."""

from collections import Counter
from decimal import Decimal
from pathlib import Path
import tempfile
import time

from reference import digest
from sources import fetch, measurements, qasper_papers


def annotated_answer(row):
    answer = row['answer']
    value = answer['free_form_answer']
    if answer['unanswerable']:
        value = None
    elif answer['yes_no'] is not None:
        value = 'yes' if answer['yes_no'] else 'no'
    elif answer['extractive_spans']:
        value = ', '.join(answer['extractive_spans'])
    return dict(annotation=row['annotation_id'], value=value,
                evidence=[digest(text.encode()) for text in answer['evidence']])


def audit_published(reference):
    start = time.monotonic()
    key = reference.read_key()
    checked = Counter()
    mismatches = []
    labels = dict(mean='Sample Mean', sd='Sample Standard Deviation', lag='Sample Autocorrelation')
    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory)
        papers = qasper_papers(folder) if any(q['kind'] == 'paper-question' for q in reference.questions.values()) else {}
        series = {}
        for qid, q in reference.questions.items():
            w = reference.works[q['work']]
            entry = key[qid]
            if q['kind'] == 'paper-question':
                paper = papers[w['id'].rsplit('/', 1)[-1]]
                annotation = next((r for r in paper['qas'] if r['question_id'] == qid), None)
                valid = (annotation is not None and annotation['question'] == q['question']
                         and [annotated_answer(r) for r in annotation['answers']] == entry['alternatives'])
                basis = 'published_paper_annotations'
            elif q['kind'] in ('number', 'recorded-direction'):
                if w['id'] not in series:
                    data = fetch(w['source'], folder / 'measurements.dat', 1 << 20)
                    observations = measurements(data)
                    if digest(observations) != w['sha256']:
                        raise ValueError(f'published observations differ: {w["id"]}')
                    series[w['id']] = (data.decode('ascii').splitlines(), observations.splitlines()[1:])
                lines, values = series[w['id']]
                if q['kind'] == 'number':
                    label = labels[q['operation']]
                    value, = [line.rsplit(':', 1)[1].strip() for line in lines if line.startswith(label)]
                    basis = 'published_certified_values'
                else:
                    value = 'yes' if Decimal(values[-1].decode()) > Decimal(values[0].decode()) else 'no'
                    basis = 'derived_from_published_observations'
                valid = entry['alternatives'] == [dict(value=value, evidence=[w['sha256']])]
            else:
                checked['requires_source_review'] += 1
                continue
            checked[basis] += 1
            if not valid or entry['reference'] != w['id']:
                mismatches.append(qid)
    return dict(reference_pin=reference.pin, split=reference.split, checked=checked, mismatches=mismatches,
                elapsed_seconds=round(time.monotonic() - start, 3))
