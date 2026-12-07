"""Reconstruct local source bytes from the frozen publisher locators."""

import concurrent.futures
import json
import re
import subprocess
import tarfile
import tempfile
import time
import urllib.request
from urllib.parse import urlsplit, urlunsplit
from pathlib import Path

from reference import digest, encoded


QASPER = 'https://qasper-dataset.s3-us-west-2.amazonaws.com/qasper-test-and-evaluator-v0.3.tgz'
QASPER_DIGEST = '72a52a41193e2838b8074f80ac074b94f956b84886c36a61c58a7df4171bdd72'


class SecureRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlsplit(newurl)
        if parsed.scheme not in ('http', 'https'):
            raise ValueError('unsupported redirect scheme')
        url = urlunsplit(parsed._replace(scheme='https'))
        return super().redirect_request(req, fp, code, msg, headers, url)


def fetch(url, path, limit):
    if urlsplit(url).scheme != 'https':
        raise ValueError('source URL must use HTTPS')
    agent = 'NAOME-Research-Corpus/1.0 (public scholarly reproducibility study)'
    request = urllib.request.Request(url, headers={'User-Agent': agent, 'Accept': '*/*'})
    try:
        with urllib.request.build_opener(SecureRedirect).open(request, timeout=15) as response:
            data = response.read(limit + 1)
    except OSError:
        result = subprocess.run(['curl', '--fail', '--silent', '--show-error', '--location',
                                 '--proto', '=https', '--proto-redir', '=https', '--max-time', '45',
                                 '--max-filesize', str(limit), '--user-agent', agent, '--output',
                                 str(path), '--', url], capture_output=True)
        if result.returncode:
            raise ValueError(result.stderr.decode(errors='replace').strip()[:250])
        data = path.read_bytes()
    if len(data) > limit:
        raise ValueError('source exceeds size limit')
    return data

def measurements(data):
    match = re.search(rb'^Data:\s*Y\s*\n-+\s*\n(.*)$', data.replace(b'\r\n', b'\n'), re.M | re.S)
    if not match:
        raise ValueError('unrecognized NIST observation table')
    observations = [line.strip() for line in match[1].splitlines() if line.strip()]
    return b'y\n' + b'\n'.join(observations) + b'\n'


def qasper_papers(temp):
    path = temp / 'qasper.tgz'
    data = fetch(QASPER, path, 8 << 20)
    if digest(data) != QASPER_DIGEST:
        raise ValueError('QASPER upstream archive differs from the frozen release')
    path.write_bytes(data)
    with tarfile.open(path, 'r:gz') as archive:
        return json.load(archive.extractfile('qasper-test-v0.3.json'))


def paper_texts(temp):
    papers = qasper_papers(temp)
    fields = ('title', 'abstract', 'full_text', 'figures_and_tables')
    return {'https://arxiv.org/abs/' + pid: encoded({k: paper[k] for k in fields})
            for pid, paper in papers.items()}


def cached(path, work):
    return path.is_file() and path.stat().st_size == work['bytes'] and digest(path.read_bytes()) == work['sha256']


def hydrate(reference, destination):
    started = time.monotonic()
    destination.mkdir(parents=True, exist_ok=True)
    missing = [work for work in reference.works.values() if not cached(destination / work['sha256'], work)]
    failures = {}
    with tempfile.TemporaryDirectory(dir=destination) as folder:
        temp = Path(folder)
        papers = {}
        if any(work['source'] == QASPER for work in missing):
            try:
                papers = paper_texts(temp)
            except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as error:
                failures.update({w['id']: str(error) for w in missing if w['source'] == QASPER})

        def acquire(work):
            with tempfile.TemporaryDirectory(dir=temp) as isolated:
                recover(work, Path(isolated) / 'source')

        def recover(work, path):
            if work['source'] == QASPER:
                data = papers[work['id']]
            else:
                data = fetch(work['source'], path, max(work['bytes'], 1 << 20))
                if work['form'] == 'measurement-series':
                    data = measurements(data)
            if len(data) != work['bytes'] or digest(data) != work['sha256']:
                raise ValueError('retrieved bytes differ from the frozen source')
            path.write_bytes(data)
            path.replace(destination / work['sha256'])

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            jobs = {pool.submit(acquire, w): w['id'] for w in missing if w['id'] not in failures}
            for job in concurrent.futures.as_completed(jobs):
                try:
                    job.result()
                except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
                    failures[jobs[job]] = str(error)

    return dict(reference_pin=reference.pin, works=len(reference.works),
                already_verified=len(reference.works) - len(missing),
                reconstructed=len(missing) - len(failures), unavailable=failures,
                elapsed_seconds=round(time.monotonic() - started, 3))
