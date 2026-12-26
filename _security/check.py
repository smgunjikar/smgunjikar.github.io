"""Portfolio integrity checks. Run from the repository root with Python 3.10+."""
import argparse
import base64
import hashlib
import json
import re
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / '_security/manifest.json'
PAGES = 'index viewer molarch bainp maria alphafold3 consulting freelance'.split()
FILES = [name+'.html' for name in PAGES]
LINKS = {
    'https://github.com/smgunjikar'+suffix for suffix in
    ['', '/MolArch', '/MolArch#visualization-gallery', '/BAINP', '/MARIA',
     '/alphafold3', '/alphafold3/tree/main/tutorials']
} | {'https://smgunjikar.github.io/', 'https://www.fiverr.com/sourabh_gun',
     'https://www.upwork.com/freelancers/~01f63a9448a0886e84',
     'https://www.linkedin.com/in/sourabh-gunjikar1575/'}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def sources(doc, tag):
    blocks = re.findall(fr'<{tag}>(.*?)</{tag}>', doc, re.S)
    hashes = [base64.b64encode(hashlib.sha256(x.encode()).digest()).decode() for x in blocks]
    return ' '.join("'sha256-"+h+"'" for h in hashes) or "'none'"

def policy(doc):
    return ('<meta http-equiv="Content-Security-Policy" content="'
            "default-src 'none'; base-uri 'none'; object-src 'none'; form-action 'none'; "
            "frame-src 'none'; connect-src 'none'; worker-src 'none'; img-src data:; "
            "script-src "+sources(doc,'script')+"; script-src-attr 'none'; "
            "style-src "+sources(doc,'style')+"; style-src-attr 'none'; "
            "require-trusted-types-for 'script'; trusted-types 'none'; upgrade-insecure-requests"
            '"><meta name="referrer" content="no-referrer">')

HEAD = '<head><meta charset="utf-8">'
class Check(HTMLParser):
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        require(len(a)==len(attrs),'duplicate attribute')
        require(tag not in ('base','iframe','frame','embed','object','form','foreignobject'),'unexpected tag')
        require(not any(k.startswith('on') or k in ('style','srcset','ping','srcdoc','xlink:href') for k in a),'unexpected attribute')
        if tag=='meta' and 'http-equiv' in a:
            require(a['http-equiv']=='Content-Security-Policy','unexpected meta')
        if tag=='script':
            require(not a or a=={'type':'application/ld+json'},'unexpected script attributes')
        if 'src' in a:
            require(tag=='img' and a['src'].startswith('data:image/jpeg;base64,'),'unexpected image source')
        if 'href' in a:
            url=a['href']
            require(url in LINKS or url.split('#')[0] in FILES or url.startswith('#'),'unapproved destination')
        if a.get('target')=='_blank':
            require({'noopener','noreferrer'}<=set(a.get('rel','').split()),'window isolation missing')

def validate(doc):
    require(doc.startswith('<!doctype html>\n<html lang="en">'+HEAD+policy(doc)) or
            doc.startswith('<!doctype html><html lang="en">'+HEAD+policy(doc)), 'policy missing, late or stale')
    require(doc.count('Content-Security-Policy')==1,'duplicate policy')
    parser=Check()
    parser.feed(doc)
    parser.close()

def refresh(doc):
    doc=re.sub(r'<head>\s*<meta charset="utf-8">(?:<meta http-equiv="Content-Security-Policy" content="[^"]*"><meta name="referrer" content="no-referrer">)?',lambda m:HEAD+policy(doc),doc,count=1)
    validate(doc)
    return doc

def main():
    cli=argparse.ArgumentParser()
    cli.add_argument('--refresh',action='store_true',help='Re-pin reviewed pages only after inspecting changes')
    cli.add_argument('--live',action='store_true',help='Compare public HTML with the trusted local baseline')
    args=cli.parse_args()
    require(not(args.refresh and args.live),'separate refresh from verification')
    docs={p:(ROOT/p).read_text(encoding='utf8') for p in FILES}
    if args.refresh:
        docs={p:refresh(doc) for p,doc in docs.items()}
    for p,doc in docs.items():
        validate(doc)
    digests={p:hashlib.sha256(doc.encode()).hexdigest() for p,doc in docs.items()}
    if args.refresh:
        for p,doc in docs.items():
            (ROOT/p).write_text(doc,encoding='utf8',newline='\n')
        MANIFEST.write_text(json.dumps(digests,indent=2)+'\n',encoding='utf8')
    require(json.loads(MANIFEST.read_text())==digests,'page differs from approved baseline')
    doc=docs['index.html']
    for bad in (doc.replace("default-src 'none'","default-src 'self'"),doc.replace('<script>','<script> ',1),
                doc.replace('<style>','<style> ',1),doc.replace('https://www.fiverr.com/sourabh_gun','https://example.invalid/'),
                doc.replace('rel="noopener noreferrer"','rel=""')):
        try:
            validate(bad)
        except ValueError:
            continue
        raise ValueError('regression test missed change')
    print('PASS: 8 pages, policy hashes, destinations, baseline, 5 rejection tests')
    if args.live:
        from urllib.request import urlopen
        for p,doc in docs.items():
            url='https://smgunjikar.github.io/'+('' if p=='index.html' else p)
            with urlopen(url,timeout=20) as r:
                require(r.url==url and r.status==200 and r.headers.get_content_type()=='text/html',p+' response changed')
                require(r.read(len(doc.encode())+1)==doc.encode(),p+' differs from local source: check deployment and caching')
            print('MATCH',p)

if __name__=='__main__':
    main()
