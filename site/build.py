"""Builds site/index.html from site/src: fits the headline and embeds the font and images, so it is one file.

    python3 site/build.py            # after editing src/index.html
    python3 site/build.py --objects  # also re-renders the boxing objects (needs Chrome, ImageMagick, cwebp)
"""
import base64, json, os, pathlib, re, subprocess, sys, tempfile

SRC = pathlib.Path(__file__).resolve().parent / 'src'
OUT = SRC.parent / 'index.html'
TMP = pathlib.Path(tempfile.mkdtemp())
ENV = {**os.environ, 'CLAUDE_JOB_DIR': str(TMP)}
OBJECTS = {'glove': (0, 1700, 1060, 12, True), 'watch': (1, 1080, 1368, 11, False), 'bell': (2, 1000, 1340, 11, True),
           'ring': (3, 2400, 1000, 11, False), 'hung': (4, 1240, 1720, 12, True), 'rope': (5, 320, 80, 8, False)}
(TMP / 'tmp').mkdir()

if '--objects' in sys.argv:
    jobs = [dict(obj=o, w=w, h=h, dot=d, out=str(TMP / f'{n}.png')) for n, (o, w, h, d, _) in OBJECTS.items()]
    subprocess.run(['node', SRC / 'render.mjs', json.dumps(jobs)], check=True, env=ENV)
    for n, (*_, trim) in OBJECTS.items():
        png = TMP / f'{n}.png'
        if trim: subprocess.run(['magick', png, '-trim', '+repage', png], check=True)
        subprocess.run(['cwebp', '-quiet', '-near_lossless', '40', '-z', '9', '-m', '6', png, '-o', SRC / 'img' / f'{n}.webp'], check=True)
        print(n, subprocess.run(['magick', 'identify', '-format', '%wx%h', png], capture_output=True, text=True).stdout)

data = lambda path, mime: f'data:{mime};base64,' + base64.b64encode(path.read_bytes()).decode()
html = (SRC / 'index.html').read_text()
html = html.replace('url(archivo.woff2)', f"url({data(SRC / 'archivo.woff2', 'font/woff2')})")
html = re.sub(r'(src="|srcset="|url\()([a-z]+)\.webp', lambda m: m[1] + data(SRC / 'img' / f'{m[2]}.webp', 'image/webp'), html)
OUT.write_text(html)

# Each headline line fills its share (data-fit, in per cent) of the measure: measured once here, plain CSS after.
JS = """document.fonts.ready.then(() => [...document.querySelectorAll('[data-fit]')].map((e) => {
  e.querySelectorAll('i').forEach((i) => { i.style.animation = 'none'; i.style.transform = 'none'; });
  const r = document.createRange(); r.selectNodeContents(e);
  return +(parseFloat(e.style.getPropertyValue('--k')) * e.parentElement.clientWidth * e.dataset.fit / 100 / r.getBoundingClientRect().width * .998).toFixed(3); }))"""
run = subprocess.run(['node', SRC / 'shot.mjs', OUT.as_uri(), TMP / 'x.png', '1440', '900', '1', JS], capture_output=True, text=True, env=ENV)
sizes = iter(json.loads(run.stdout.splitlines()[0]))
OUT.write_text(re.sub(r'--k: 10" data-fit="\d+"', lambda m: f'--k: {next(sizes)}"', html))
print(f'{OUT.stat().st_size // 1024} KB')
