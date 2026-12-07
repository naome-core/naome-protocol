"""Disclose reported scientific readings with their questions, method and original sources."""

from collections import Counter
from pathlib import Path
import tempfile

from archive import Archive, frozen_sender, inventory, paper_passages, targets, transfer
from reference import digest, indexed, write


def verify_readings(archive, head, manifest, rows, works, questions, method, reference, scratch):
    root = archive.run('show', head, manifest)
    if root['kind'] != 'manifest' or root['fields']['reference_pin'] != reference.pin:
        raise ValueError('received a different readings manifest')
    records = {}
    cited = {}
    for rid in targets(root, 'reading'):
        doc = archive.run('show', head, rid)
        qid = doc['subject']
        if qid in records or qid not in rows or doc['kind'] != 'derivation' or doc['fields'] != rows[qid]:
            raise ValueError('received a different reported reading')
        question_id, question = questions[qid]
        wid = question['work']
        if (targets(doc, 'question') != [question_id] or targets(doc, 'source') != [works[wid][0]]
                or targets(doc, 'method') != [method]):
            raise ValueError('received a different question, source or method binding')
        if archive.run('show', head, question_id)['fields'] != question:
            raise ValueError('question differs from the original question')
        view = archive.run('question', question_id, '--head', head)
        if not any(r['id'] == rid and r['kind'] == 'derivation' for r in view['records']):
            raise ValueError('reading is not discoverable from the received question')
        records[qid] = rid
        cited.setdefault(wid, []).append(qid)
    if records.keys() != rows.keys():
        raise ValueError('some readings did not arrive')
    unresolved = {}
    for wid, qids in cited.items():
        work = reference.works[wid]
        source = archive.run('show', head, works[wid][0])
        descriptor, = targets(source, 'payload')
        if descriptor != works[wid][1] or source['fields']['sha256'] != work['sha256']:
            raise ValueError('source descriptor differs from the original')
        path = scratch / 'recovered'
        archive.run('recover', head, descriptor, path, '--bytes', work['bytes'])
        if digest(path.read_bytes()) != work['sha256']:
            raise ValueError('received different source bytes for a reading')
        if work['media'] == 'application/pdf':
            import pypdfium2 as pdf
            with pdf.PdfDocument(path) as doc:
                available = {f'pdf-page:{i}' for i in range(1, len(doc) + 1)}
        else:
            available, _ = paper_passages(path)
        for qid in qids:
            missing = [e for e in rows[qid].get('evidence', []) if e not in available]
            if missing:
                unresolved[qid] = missing
        path.unlink()
    return dict(records=records, verified_works=len(cited), unresolved_citations=unresolved)


def exchange_readings(binary, reference, folder, submission, method, destination, expected_head):
    sender, root_id = frozen_sender(binary, reference, folder, expected_head)
    if submission.get('reference_pin') != reference.pin or submission.get('split', 'all') != reference.split:
        raise ValueError('readings belong to a different examination')
    submitted = indexed(submission['answers'])
    if not submitted.keys() <= reference.questions.keys():
        raise ValueError('unknown question in submission')
    rows = {}
    for qid, q in reference.questions.items():
        if q['kind'] not in ('paper-question', 'source-reading'):
            continue
        row = submitted.get(qid)
        if row is None or row.get('source_sha256') != reference.works[q['work']]['sha256']:
            raise ValueError(f'missing reading or different source: {qid}')
        if not isinstance(row.get('status'), str):
            raise ValueError(f'missing reading status: {qid}')
        selectors = row.get('evidence', [])
        if not isinstance(selectors, list) or not all(isinstance(s, str) for s in selectors):
            raise ValueError(f'invalid citation list: {qid}')
        rows[qid] = row
    if not rows or not isinstance(method, dict) or not method:
        raise ValueError('expected text readings and a description of their method')
    destination = Path(destination).resolve()
    if destination.exists():
        raise ValueError('readings destination already exists')
    destination.parent.mkdir(exist_ok=True, parents=True)
    total_bytes = sum(w['bytes'] for w in reference.works.values())
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        scratch = Path(temp)
        writer = Archive(binary, scratch / 'workspace.sqlite')
        transfer(sender, writer, expected_head, scratch, total_bytes)
        works, questions = inventory(writer, reference, expected_head, root_id)
        method_id = writer.put('plan', 'Reported scientific reading method', method)
        links = []
        for qid, row in rows.items():
            question_id, question = questions[qid]
            source_id, _ = works[question['work']]
            rid = writer.put('derivation', qid, row, [('question', question_id),
                             ('source', source_id), ('method', method_id)])
            links.append(('reading', rid))
        manifest = writer.put('manifest', 'Reported scientific readings',
                              {'reference_pin': reference.pin, 'source_head': expected_head}, links)
        head = writer.run('snapshot', 'Reported scientific readings', '--root', manifest)
        bundle = scratch / 'bundle'
        bundle.mkdir()
        recipient = Archive(binary, bundle / 'readings.sqlite')
        pages = transfer(writer, recipient, head, scratch, total_bytes)
        received_method = recipient.run('show', head, method_id)
        if received_method['kind'] != 'plan' or received_method['fields'] != method:
            raise ValueError('reading method did not arrive intact')
        result = verify_readings(recipient, head, manifest, rows, works, questions, method_id, reference, scratch)
        receipt = dict(head=head, root=manifest, source_head=expected_head, reference_pin=reference.pin,
                       method=method_id, statuses=Counter(r['status'] for r in rows.values()),
                       exchange_pages=pages, **result)
        write(bundle / 'receipt.json', receipt)
        bundle.rename(destination)
    return receipt
