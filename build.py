"""בונה את האפליקציה העצמאית מתוך אותו קוד של הלוח: python3 build.py <גרסה>"""
import re,sys,shutil,os
V=sys.argv[1];D='docs'
shutil.rmtree(D,ignore_errors=True);os.makedirs(D)
s=open('src/luach.html',encoding='utf8').read()
s=re.sub(r'<title>.*?</title>\s*|<meta name="claude:[^>]*>\s*','',s)
s=s.replace('https://cdn.jsdelivr.net/npm/dompurify@3.5.0/dist/purify.min.js','purify.min.js')
i=s.index('<div id="root">');head,body=s[:i],s[i:]
j=body.index('<script src="purify')
body=body[:j]+'<script src="https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2.49.4"></script>\n<script src="config.js"></script>\n<script src="cloud.js"></script>\n'+body[j:]
doc=f'''<!doctype html><html lang="he" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>לוח מודעות</title><meta name="description" content="לוח מודעות דיגיטלי: עורכים בטאבלט, מציגים במסך"><meta name="robots" content="noindex"><meta name="theme-color" content="#0f5b66"><link rel="manifest" href="manifest.webmanifest"><link rel="icon" href="icon-192.png"><style>:root{{color-scheme:light}}body{{margin:0}}img{{max-width:100%}}[hidden]{{display:none!important}}claude-people,claude-comment{{display:none}}</style>{head}</head><body>{body}</body></html>'''
open(f'{D}/index.html','w',encoding='utf8').write(doc)
for f in('cloud.js','sw.js','config.js','manifest.webmanifest'):open(f'{D}/{f}','w',encoding='utf8').write(open('src/'+f,encoding='utf8').read().replace('__VERSION__',V))
for f in('icon-192.png','icon-512.png','icon-mask.png'):shutil.copy('src/'+f,D)
shutil.copy('src/purify.min.js',D)
shutil.copytree('src/art',f'{D}/art')
print('built',V,sum(os.path.getsize(f'{D}/{f}') for f in os.listdir(D) if os.path.isfile(f'{D}/{f}')))
open(f'{D}/.nojekyll','w').close()
for f in('src/install.html','android/luach.apk'):shutil.copy(f,D)
