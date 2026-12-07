"""Explain reader participation and published evidence gaps independently of the score."""

from collections import Counter, defaultdict


def diagnose(reference, submission, outcomes, available):
    key = reference.read_key()
    readers = defaultdict(Counter)
    blockers = {}
    recoverability = defaultdict(Counter)
    answers = {row['id']: row for row in submission['answers']}
    for qid, q in reference.questions.items():
        row = answers.get(qid, {})
        readers[row.get('reader', row.get('status', 'not_submitted'))][outcomes[qid]] += 1
        if q['kind'] != 'paper-question' or available is None or q['work'] not in available:
            continue
        passages, figures = available[q['work']]
        alternatives = []
        for a in key[qid]['alternatives']:
            evidence = set(a['evidence'])
            problems = []
            if a['value'] is not None and not evidence:
                problems.append('no_supporting_selector_in_key')
            missing = evidence - passages
            if missing & figures:
                problems.append('figure_or_table_bytes_absent')
            if missing - figures:
                problems.append('unresolved_text_selector')
            alternatives.append(problems)
        if all(alternatives):
            blockers[qid] = alternatives
            group = 'no_recoverable_accepted_alternative'
        else:
            group = 'at_least_one_recoverable_accepted_alternative'
        recoverability[group][outcomes[qid]] += 1
    return dict(by_reader=readers, paper_reference_recoverability=recoverability,
                paper_reference_blockers=blockers)
