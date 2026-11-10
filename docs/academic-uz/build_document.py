"""O‘zbekcha akademik hujjatni mahalliy dalillardan qayta yaratish."""
from pathlib import Path
import csv, json, hashlib, html, re, tomllib, collections, shutil, math
ROOT=Path(__file__).resolve().parents[2]
OUT=Path(__file__).resolve().parent
A=OUT/'ilovalar'; AS=OUT/'assets'
def read(p): return json.loads((ROOT/p).read_text())
def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def csvwrite(name,rows):
    if not rows:return
    fields=list(dict.fromkeys(k for r in rows for k in r))
    with (A/name).open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(rows)
def dump(name,data): (A/name).write_text(json.dumps(data,ensure_ascii=False,indent=2))
E=read('docs/android-benign-evaluation.json'); M=read('rules/android-model/manifest.json'); T=read('docs/android-model-temporal-evaluation.json'); L=read('docs/android-llm-finetuning-evaluation.json')
refs=[]
def ref(key,title,url,kind='Vosita / rasmiy hujjat',author='',year=''):
    refs.append(dict(id=key,number=len(refs)+1,title=title,url=url,kind=kind,author=author,year=year,accessed='2026-10-23'))
ref('lamda','LAMDA: ma’lumotlar to‘plami va kartasi','https://huggingface.co/datasets/IQSeC-Lab/LAMDA','O‘qitish ma’lumotlari','IQSeC-Lab','2025')
ref('lamdapaper','LAMDA: A Longitudinal Android Malware Benchmark for Concept Drift Analysis','https://arxiv.org/abs/2505.18551','Ilmiy maqola','Md Ahsanul Haque va boshq.','2025')
ref('extractor','LAMDA DREBIN belgi ajratgichi — mahkamlangan reviziya',M['source']['extractor'],'Belgi spetsifikatsiyasi','IQSeC-Lab')
ref('drebin','Drebin: Effective and Explainable Detection of Android Malware in Your Pocket','https://www.ndss-symposium.org/ndss2014/ndss-2014-programme/drebin-effective-and-explainable-detection-android-malware-your-pocket/','Ilmiy asos; original DREBIN korpusi bevosita olinmagan','Daniel Arp va boshq.','2014')
ref('pscout','PScout: Analyzing the Android Permission Specification','https://security.csl.toronto.edu/blog/wp-publications/auccs2012/','API-ruxsat xaritasining ilmiy kelib chiqishi','Kathy Wain Yee Au, Yi Fan Zhou, Zhen Huang, David Lie','2012')
ref('lightgbmpaper','LightGBM: A Highly Efficient Gradient Boosting Decision Tree','https://proceedings.neurips.cc/paper_files/paper/2017/hash/6449f44a102fde848669bdd9eb6b76fa-Abstract.html','Ilmiy maqola','Guolin Ke va boshq.','2017')
ref('lightgbm','LightGBM rasmiy hujjatlari','https://lightgbm.readthedocs.io/en/stable/')
ref('maleval','MalEval — ma’lumotlar to‘plami','https://huggingface.co/datasets/Xinzxr/MalEval','APK baholash korpusi','Xinzxr')
ref('malevalrepo','MalEval: Fine-Grained Malware Behavior Auditing','https://github.com/ZhengXR930/MalEval','Baholash metodologiyasi / rasmiy kod','MalEval mualliflari','2026')
ref('ashish','Android malware research corpus — mahkamlangan reviziya','https://github.com/ashishb/android-malware/tree/3097faef00fb38afaf4bb90e25167907047ec607','Tarixiy APK va LLM dalil parchalari manbasi')
ref('fdroid','F-Droid ilovalar katalogi','https://f-droid.org/en/packages/','Bezarar nazoratlarning bir qismi')
ref('fossify','Fossify ochiq kodli ilovalari','https://github.com/FossifyOrg','Bezarar nazoratlar')
ref('secuso','SECUSO Privacy Friendly QR Scanner','https://github.com/SecUSo/privacy-friendly-qr-scanner','Bezarar nazorat va LLM test parchasi')
ref('qwen','Qwen3-4B: bazaviy modelning mahkamlangan reviziyasi','https://huggingface.co/Qwen/Qwen3-4B/tree/1cfa9a7208912126459214e8b04321603b3df60c','LLM bazaviy vaznlari','Qwen')
ref('lora','LoRA: Low-Rank Adaptation of Large Language Models','https://arxiv.org/abs/2106.09685','Ilmiy maqola','Edward J. Hu va boshq.','2021')
ref('peft','Hugging Face PEFT: LoRA','https://huggingface.co/docs/peft/package_reference/lora')
ref('llamacpp','llama.cpp — GGUF konvertori, mahkamlangan reviziya','https://github.com/ggml-org/llama.cpp/blob/1ba568c5ad5c6c718984bd2bf4e7c71485b706f9/convert_lora_to_gguf.py')
ref('ollama','Ollama v0.40.5 — model yaratish implementatsiyasi','https://github.com/ollama/ollama/blob/v0.40.5/server/create.go')
ref('androguard','Androguard rasmiy repozitoriysi','https://github.com/androguard/androguard')
ref('quark','Quark-Engine rasmiy hujjatlari','https://quark-engine.readthedocs.io/en/latest/')
ref('quarkrules','Quark qoidalari — mahkamlangan reviziya','https://github.com/quark-engine/quark-rules/tree/80c902f420cf0b7d70ef9e41a9095e445171d01e')
ref('flowdroid','FlowDroid: statik ma’lumot oqimini tahlil qilish','https://github.com/secure-software-engineering/FlowDroid')
ref('ghidra','Ghidra teskari muhandislik platformasi','https://github.com/NationalSecurityAgency/ghidra')
ref('apkid','APKiD: packer, protector va obfuscator identifikatsiyasi','https://github.com/rednaga/APKiD')
ref('frida','Frida: Android dinamik instrumentatsiyasi','https://frida.re/docs/android/')
ref('android','Android Emulator buyruq qatori','https://developer.android.com/studio/run/emulator-commandline')
ref('snapshot','Android Emulator holat nusxalari','https://developer.android.com/studio/run/emulator-snapshots')
ref('clamav','ClamAV rasmiy hujjatlari','https://docs.clamav.net/')
ref('yarax','YARA-X rasmiy hujjatlari','https://virustotal.github.io/yara-x/')
ref('yararules','Yara-Rules tarixiy Android qoidalari — reviziya','https://github.com/Yara-Rules/rules/tree/0f93570194a80d2f2032869055808b0ddcdfb360/deprecated/Android')
ref('vt','VirusTotal: fayl haqidagi ma’lumot API','https://docs.virustotal.com/reference/file-info')
ref('bazaar','MalwareBazaar API va metama’lumotlar','https://bazaar.abuse.ch/api/')
ref('circl','CIRCL hashlookup','https://circl.lu/services/hashlookup/')
ref('fastapi','FastAPI','https://fastapi.tiangolo.com/')
ref('next','Next.js','https://nextjs.org/docs')
ref('celery','Celery','https://docs.celeryq.dev/en/stable/')
ref('postgres','PostgreSQL','https://www.postgresql.org/docs/')
ref('weasy','WeasyPrint','https://doc.courtbouillon.org/weasyprint/stable/')
ref('docker','Docker konteyner xavfsizligi','https://docs.docker.com/engine/security/')
ref('zazdi','Zazdi botnetining FCM orqali aloqasi — original tadqiqot','https://www.sonicwall.com/it-it/blog/the-android-zazdi-botnet-uses-fcm-to-communicate-with-its-infected-bots','Amaliy holatning tashqi tavsifi','SonicWall','2019')
ref('simplocker','Simplocker: new variants — original tadqiqot','https://www.welivesecurity.com/2014/06/25/simplocker-new-variants/','MalEval namunasi uchun tashqi oila tavsifi','ESET','2014')
ref('tesseract','TESSERACT: Eliminating Experimental Bias in Malware Classification across Space and Time','https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury','Baholash dizayni uchun qo‘shimcha ilmiy asos; dastur komponenti emas','Feargus Pendlebury va boshq.','2019')
R={r['id']:r for r in refs}
def c(*keys): return ' '.join(f'<a class="cite" href="{html.escape(R[k]["url"])}">[{R[k]["number"]}]</a>' for k in keys)
def esc(v):return html.escape(str(v))
# Har bir APK uchun manba yozuvlarini SHA-256 bo‘yicha bog‘lash.
manifest_paths=list((ROOT/'docs').glob('*manifest.json'))+[ROOT/p for p in ['var/apk-holdout/manifest.json','var/apk-holdout/benign-manifest.json','var/apk-validation/malware/source.json','var/android-recall-20261021/functional-benign/manifest.json','var/android-deep-20261021/fresh10/manifest.json','var/android-flow-20261022/fresh10/manifest.json','var/ui-benchmark-20261021/manifest.json']]
origins=collections.defaultdict(list)
for p in manifest_paths:
    d=json.loads(p.read_text()); rows=d if isinstance(d,list) else d.get('samples',[]); source={} if isinstance(d,list) else d.get('source',{})
    for s in rows:
        if 'sha256' not in s:continue
        urls=[]
        for k in ('source','url','reference_url','source_page'):
            if isinstance(s.get(k),str) and s[k].startswith('https://'):urls.append(s[k])
        if isinstance(source,dict):urls += [v for k,v in source.items() if k in ('dataset','repository') and isinstance(v,str) and v.startswith('https://')]
        origins[s['sha256']].append({'manifest':str(p.relative_to(ROOT)),'urls':urls,'source_revision':source.get('revision','') if isinstance(source,dict) else ''})
rows=[]
for s in E['samples']:
    os=origins[s['sha256']]; urls=list(dict.fromkeys(u for o in os for u in o['urls']))
    rows.append({'sha256':s['sha256'],'label':s['label'],'family':s['family'],'package':s.get('package',''),'score':s['score'],'signature_independent_score':s['independent_score'],'analysis_complete':s['analysis_complete'],'seconds':s['seconds'],'deep_enabled':s['label']=='benign','source_urls':' | '.join(urls),'source_manifests':' | '.join(dict.fromkeys(o['manifest'] for o in os)),'label_independently_verified':s.get('independent_label_verified',False),'coverage_warnings':json.dumps(s.get('coverage_warnings',{}),ensure_ascii=False),'evaluation_status':'previously_used_regression'})
csvwrite('apk_145_natija_va_manbalar.csv',rows)
dump('apk_manba_boglanishlari.json',{s['sha256']:origins[s['sha256']] for s in E['samples']})
inputs=read('docs/android-model-training-inputs.json'); splits={i['path']:i for i in T['inputs']}
training_files=[]
for f in inputs['files']:
    sp=splits.get(f['path'],{})
    training_files.append({**f,'url':f'https://huggingface.co/datasets/IQSeC-Lab/LAMDA/resolve/{inputs["revision"]}/{f["path"]}','revision':inputs['revision'],'project_split':sp.get('split','feature_mapping'),'included_rows':sp.get('included',''),'excluded_rows':sp.get('excluded','')})
csvwrite('lamda_25_fayl_havola_sha256.csv',training_files)
basechecks=read('var/llm-training/base-checksums.json')
csvwrite('qwen3_bazaviy_vaznlar.csv',[{'filename':name,**data,'revision':'1cfa9a7208912126459214e8b04321603b3df60c','url':'https://huggingface.co/Qwen/Qwen3-4B/resolve/1cfa9a7208912126459214e8b04321603b3df60c/'+name} for name,data in basechecks.items()])
csvwrite('model_621_belgi.csv',[{'index':i,'feature':v} for i,v in enumerate(M['features'])])
pilot=[json.loads(x) for x in (ROOT/'training/android_reverse/pilot.jsonl').read_text().splitlines()]
llm_rows=[]
for s in pilot:
    p=s['provenance']; os=origins.get(p.get('sha256',''),[])
    llm_rows.append({'id':s['id'],'split':s['split'],'lineage':s['lineage'],'kind':p['kind'],'apk_sha256':p.get('sha256',''),'context_sha256':p.get('context_sha256',''),'source_description':p.get('source',''),'source_urls':' | '.join(dict.fromkeys(u for o in os for u in o['urls'])),'annotation':s['annotation']['author']})
csvwrite('llm_38_misol_provenance.csv',llm_rows)
lock=tomllib.loads((ROOT/'uv.lock').read_text()); deps=[]
for p in lock['package']:
    if 'version' in p:deps.append({'ecosystem':'Python','package':p['name'],'version':p['version'],'registry':p.get('source',{}).get('registry','local'),'project_url':f'https://pypi.org/project/{p["name"]}/{p["version"]}/','role':'uv.lock; asosiy va yordamchi bog‘liqliklar'})
pkg=read('apps/web/package-lock.json')
for path,p in pkg.get('packages',{}).items():
    if not path or 'version' not in p:continue
    deps.append({'ecosystem':'npm','package':path.split('node_modules/')[-1],'version':p['version'],'registry':p.get('resolved',''),'role':'dev' if p.get('dev') else 'runtime/transitive','license':p.get('license','')})
for k,v in L['training']['versions'].items():deps.append({'ecosystem':'Python-training','package':k,'version':v,'role':'LLM tajribasining alohida muhiti'})
csvwrite('dasturiy_bogliqliklar.csv',deps)
source_files=['docs/android-benign-evaluation.json','docs/android-benign-release-validation.json','docs/android-benign-release-freeze.json','docs/android-model-training-inputs.json','docs/android-model-temporal-evaluation.json','docs/android-model-grouped-semantic-evaluation.json','docs/android-model-grouped-full-evaluation.json','docs/android-model-rejected-threshold.json','docs/android-model-extractor-parity.json','docs/android-llm-finetuning-evaluation.json','docs/android-hybrid-validation.json','docs/android-hybrid-freeze.json','docs/android-flow-evaluation.json','docs/android-detection-fix-validation.json','rules/android-model/manifest.json','training/android_reverse/manifest.json','rules/yara/community/manifest.json','var/tools/quark-rules/provenance.json','var/tools/android-sdk/provenance.json','var/tools/android-sdk/instrumentation/provenance.json','var/tools/flowdroid/manifest.json','var/tools/ghidra/manifest.json','var/llm-training/base-checksums.json','var/llm-training/base-source.json','var/apk-validation/malware/source.json','services/analysis/extract.py','services/analysis/assurance.py','services/analysis/android.py','services/analysis/android_deep.py','services/analysis/android_paths.py','services/analysis/android_registers.py','services/ai/reverse.py','services/sandbox/scenarios.py','scripts/train_android_model.py','scripts/train_android_llm.py','uv.lock','apps/web/package-lock.json','NOTICE.md','LICENSE']
evidence=[{'path':p,'sha256':sha(ROOT/p),'bytes':(ROOT/p).stat().st_size} for p in source_files if (ROOT/p).exists()]
csvwrite('mahalliy_dalillar_sha256.csv',evidence)
# Mahalliy tajriba hujjatlari — qayta ko‘rib chiqish uchun, APK va maxfiy konfiguratsiyasiz.
( A/'dalillar').mkdir(exist_ok=True)
for p in source_files:
    if p.startswith(('docs/','rules/','training/','var/tools/')) and (ROOT/p).suffix=='.json':
        target=A/'dalillar'/p;target.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(ROOT/p,target)
artifacts=[]
for p in ['var/tools/flowdroid/manifest.json','var/tools/ghidra/manifest.json','var/tools/android-sdk/provenance.json','var/tools/android-sdk/instrumentation/provenance.json','var/tools/quark-rules/provenance.json','rules/yara/community/manifest.json']:
    d=read(p);artifacts.append({'manifest':p,'data':d})
dump('vosita_yuklamalari_pinned.json',artifacts)
csvwrite('bibliografiya.csv',refs)
(A/'bibliografiya.bib').write_text('\n\n'.join('@misc{aegis_'+r['id']+',\n  title = {'+r['title']+'},\n  author = {'+(r['author'] or r['title'].split(':')[0])+'},\n  url = {'+r['url']+'},\n  note = {Murojaat sanasi: 2026-10-23; '+r['kind']+'}'+(',\n  year = {'+r['year']+'}' if r['year'] else '')+'\n}' for r in refs))
# Tuzilmali hujjat bloklari barcha formatlar uchun bitta manba.
blocks=[]
def h(title):blocks.append(('h2',title))
def sub(title):blocks.append(('h3',title))
def p(text):blocks.append(('p',text))
def note(text):blocks.append(('note',text))
def table(title,heads,rows):blocks.append(('table',(title,heads,[[str(x) for x in row] for row in rows])))
def fig(name,caption):blocks.append(('figure',(name,caption)))
def code(text):blocks.append(('code',text))
h('Annotatsiya')
p('Ushbu ilmiy-texnik hujjat AegisRE loyihasining Android APK fayllarini tekshirish arxitekturasi, algoritmlari, dasturiy vositalari, ma’lumotlar manbalari, mashinali o‘qitish tajribalari va kuzatilgan natijalarini bayon qiladi. Tadqiqot obyekti — Android ilovalarining manifesti, Dalvik kodi, mahalliy kutubxonalari va cheklangan virtual muhitda kuzatilgan xatti-harakati. Tizim statik tahlil, signatura tekshiruvi, semantik belgilar asosidagi LightGBM modeli, izolyatsiyalangan dinamik kuzatuv va mahalliy katta til modeli orqali dalillarni sharhlashni birlashtiradi.')
p('2026-yil 23-oktabrdagi mahalliy qayta sinovda ilgari ishlatilgan 110 ta zararli APKdan 92 tasi birlashtirilgan ball bo‘yicha, 87 tasi esa antivirus, YARA va ma’lum xesh katalogi hissalari olib tashlanganda yuqori xavf chegarasiga yetgan. Tanlangan 35 ta bezarar nazoratda yuqori xavfli ogohlantirish kuzatilmagan; chuqur statik tekshiruv hisobga olinganda 26 ta namunada qamrov cheklovi saqlangan. Alohida LAMDA tajribasida 2025-yilga tegishli 23 ta zararli vektordan faqat bittasi aniqlangan. Bu turli tajribalar bir xil ko‘rsatkichni o‘lchamaydi va umumiy ishonchlilik foizi sifatida qo‘shilmaydi.')
p('Qwen3-4B asosidagi 38 misolli LoRA tajribasida maqsadli matn yo‘qotish funksiyasi kamaygan, biroq dalilni to‘g‘ri sharhlash yaxshilanmagan; moslashtirilgan vaznlar amaldagi tizimga o‘tkazilmagan. Hujjat muvaffaqiyatli va salbiy natijalarni birga beradi. Ushbu ish mustaqil sertifikatlash yoki ilmiy jurnal taqrizidan o‘tgan maqola emas; mavjud kod va saqlangan tajriba artefaktlarining qayta tekshiriladigan akademik tavsifidir.')
p('<b>Kalit so‘zlar:</b> Android, APK, zararli dastur, teskari muhandislik, statik tahlil, dinamik tahlil, LightGBM, LAMDA, Qwen3, LoRA, dalil kelib chiqishi, baholashdagi og‘ish.')
note('Dalillar kesimi: 2026-10-23. Hujjat uchun ilova detektori yoki model vaznlari o‘zgartirilmagan va yangi aniqlash tajribasi o‘tkazilmagan. Natijalar avval saqlangan o‘lchovlardan olingan; bibliografik manbalar hujjat tayyorlash vaqtida tekshirilgan.')
h('1. Kirish, muammo va tadqiqot savollari')
p('Android ilovasidagi xavfli imkoniyat bilan zararli maqsad bir xil tushuncha emas. SMS yuborish, joylashuv olish, shifrlash, yangi kod yuklash yoki serverga murojaat qilish qonuniy ilovalarda ham uchraydi. Shuning uchun faqat ruxsat nomi, URL satri yoki obfuskatsiya belgisi asosida ilovani zararli deb belgilash noto‘g‘ri musbat natijalarni ko‘paytiradi. Aksincha, signatura topilmagani ham faylning xavfsizligini isbotlamaydi.')
p('Loyihaning maqsadi — APK haqida tekshiriladigan dalillar yig‘ish, turli tahlil qatlamlarini bog‘lash, yuqori xavfli namunalarni ajratish va tekshiruv yetarli bo‘lmagan holatni foydalanuvchiga ochiq ko‘rsatish. Asosiy chiqishlar: qisqa xulosa, 0–100 oralig‘idagi saralash balli, qaror, qamrov holati, manbaga bog‘langan topilmalar va PDF/HTML/JSON hisobotlaridir. Ball statistik ehtimollik sifatida kalibrlanmagan.')
table('Tadqiqot savollari va ularni tekshirish shakli',['Savol','Mahalliy tekshiruv','Natijani talqin qilish'],[
['TS1. Signaturasiz dalillar foyda beradimi?','AV, YARA va xesh katalogi hissalarini olib tashlash','87/110; boshqa usullarning mustaqil noldan-kun qobiliyati emas'],
['TS2. Bezarar ilovalardagi cheklovlarni kamaytirish mumkinmi?','Bir xil 35 APK, parser va graf tuzatishlari','Asosiy statik qamrov proyeksiyasi 6→25; to‘liq chuqur statik qamrov 9'],
['TS3. CPUda LLMni moslashtirish sharh sifatini oshiradimi?','Bazaviy va LoRA modelining bir xil topshiriqlari','Yo‘qotish kamaygan, topshiriq natijasi yaxshilanmagan'],
['TS4. Dinamik kuzatuv qo‘shimcha dalil beradimi?','Simplocker, Termux va Zazdi amaliy ish oqimlari','Alohida kuzatuvlar bor; populyatsion dinamik recall o‘lchanmagan'],
['TS5. Tekshiruv qancha davom etadi?','Bosqich va yakuniy hisobot vaqtlari','Birgalikdagi CPU yuklamasi; xizmat darajasi kafolati emas']])
sub('1.1. Ish doirasi va ilmiy hissa')
p('Joriy mahsulot faqat Android APK uchun mo‘ljallangan. Desktop bajariluvchi fayllarining tahlili va marshrutlari amaldagi doiraga kirmaydi. Tizim foydalanuvchi telefonida doimiy ishlaydigan antivirus yoki faol tahdidni avtomatik to‘xtatuvchi endpoint agent emas; yuklangan APKni serverda tekshiruvchi tahlil platformasidir.')
p('Amaliy hissa ochiq vositalarni ulash bilan cheklanmaydi: manba joyi saqlanadigan dalil modeli, cheklangan chaqiruv yo‘llari va registr kuzatuvi, qamrov yetishmasligini salbiy natijadan ajratish, LLM uchun tekshiriladigan gipoteza shakli hamda tahlil–runtime–hisobot versiyalarini bog‘lash ishlab chiqilgan. Bular yangi universal aniqlash algoritmi yoki formal to‘liqlik isboti sifatida taqdim etilmaydi.')
h('2. Ilmiy asos va foydalanilgan tashqi ishlar')
p('DREBIN manifest va koddan ajratilgan statik belgilar bilan Android ilovalarini tavsiflashga oid asosiy ishlardan biridir. Ushbu loyihada original DREBIN korpusi bevosita o‘qitish to‘plami sifatida yuklangan deb hisoblanmaydi; LAMDA dagi belgi spetsifikatsiyasi va mahalliy mos ajratgich ishlatilgan. PScout asosidagi API–ruxsat xaritasi ham LAMDA repozitoriysidagi mahkamlangan nusxadan olingan. '+c('drebin','extractor','pscout'))
p('LAMDA vaqt bo‘yicha taqsimot o‘zgarishini o‘rganish uchun e’lon qilingan Android belgilari to‘plamidir. Loyihadagi vaqtga asoslangan baholash shu to‘plamning aniq reviziyasidan foydalanadi. TESSERACT ishida baholashning vaqt va namuna tanlash bilan bog‘liq og‘ishlari muhokama qilinadi; u bu hujjatda natijalarni talqin qilish uchun qo‘shimcha ilmiy asos bo‘lib, o‘rnatilgan detektor komponenti emas. '+c('lamdapaper','tesseract'))
p('LightGBM qaror daraxtlariga asoslangan gradient kuchaytirish usulini taqdim etadi. Mahalliy tajribada ushbu kutubxona 621 ta semantik belgi bilan ishlatilgan. LoRA esa bazaviy neyron tarmoq vaznlarini muzlatib, past rangli qo‘shimcha matritsalarni o‘qitishga imkon beradi; loyihadagi LLM tajribasi uning faqat oxirgi ikki transformer blokiga qo‘llangan cheklangan variantidir. '+c('lightgbmpaper','lora'))
table('Tashqi manba va loyihadagi vazifa',['Manba','Amalda foydalanish','Nimani anglatmaydi'],[
['LAMDA','LightGBM uchun tayyor statik belgi vektorlari','Millionlab APKning barchasi lokal dinamik bajarilgan emas'],['MalEval','Haqiqiy APKlarning baholash korpusi','LLMga butun MalEval korpusi bilan fine-tuning qilingan emas'],['Qwen3-4B','Tayyor bazaviy LLM va alohida LoRA tajribasi','Bazaviy model noldan o‘qitilgan emas'],['FlowDroid / Ghidra','Tanlab bajariladigan chuqur tahlil','Har bir APKning barcha oqimi va native kodi tekshirilgan emas'],['Quark / APKiD / ClamAV / YARA','Bir-birini to‘ldiruvchi tahlil qatlamlari','Vositaning har bir topilmasi zararli dastur hukmi emas'],['TESSERACT / DREBIN maqolalari','Metodologiya va belgi yondashuvini tushuntirish','Maqolalardagi aniqlash foizlari bizning natijamiz emas']])
p('MalEval o‘z manbalarida mayda darajadagi zararli xatti-harakatni audit qilish vazifasini ko‘zlaydi. Bu loyiha undan APK va manba metama’lumotlarini olgan, ammo mahalliy test dizayni va metrikalari MalEval mualliflarining to‘liq protokolini avtomatik takrorlamaydi. '+c('maleval','malevalrepo'))
h('3. Talablar va tahdid modeli')
p('Tizim yuklangan faylni, fayl nomini, manifestni, DEX satrlarini, URLlarni, parser chiqishini va LLMga beriladigan parchalarni ishonchsiz kirish deb oladi. Hujumchi arxiv hajmini oshirishi, parserni qiyinlashtirishi, kodni shifrlashi, tahlil muhitini aniqlashi yoki modelga buyruq kabi ko‘rinadigan matn joylashtirishi mumkin. Ilova kontenti tizim konfiguratsiyasini o‘zgartirish yoki hostda buyruq bajarish vakolatiga ega emas.')
table('Tahdidlar va nazoratlar',['Tahdid','Amaldagi nazorat','Qoldiq cheklov'],[
['ZIP bomb / juda katta APK','128 MiB yuklash, 256 MiB ochilgan hajm; a’zo va siqish chegaralari','Chegaradan tashqaridagi mazmun tekshirilmaydi'],['Parser yoki native vosita xatosi','Jarayon resurs chegaralari, vaqt limiti, xato dalili','Host foydalanuvchisi ostidagi dev jarayoni VM izolyatsiyasiga teng emas'],['LLM prompt-injection','Dalil ishonchsiz deb ko‘rsatiladi, ruxsat etilgan ID va sxema tekshiriladi','Erkin matndagi mantiqiy xatolar qolishi mumkin'],['Namuna orqali tashqi aloqalar','APK VMsi uchun tashqi tarmoq yopiq; HTTP simulyatsiya lokal','Internetga bog‘liq zararli yo‘l uyg‘onmasligi mumkin'],['Hisobot orqali XSS / URL fetch','HTML escaping, tashqi resurs olish cheklangan','Kutubxonalarning o‘z zaifliklari alohida boshqariladi'],['Workspace ma’lumotiga ruxsatsiz kirish','Sessiya, rol va workspace tekshiruvi; CSRF','Internetga ochiq xizmat alohida xavfsizlik auditini talab qiladi']])
p('Zararli dastur va zaif ilova farqlanadi: masalan, noto‘g‘ri eksport qilingan komponent yoki zaif TLS siyosati xavfsizlik topilmasidir, lekin uning o‘zi zararli niyatni isbotlamaydi. Xuddi shuningdek, “cracked” yoki o‘zgartirilgan ilova nomi dalil o‘rnini bosa olmaydi. Qaror kod, xatti-harakat va tekshirilgan manbalarga asoslanadi.')
h('4. Tizim arxitekturasi va ma’lumotlar modeli')
p('Veb interfeys Next.js va React asosida, API esa FastAPI asosida qurilgan. PostgreSQL namuna, tahlil, dalil va hisobot metama’lumotlarini saqlaydi. Redis va Celery statik tahlil, AI, hisobot, tashqi ma’lumot va sandbox ishlarini navbatga ajratadi. APKlar xesh bilan manzillanadigan yopiq karantinda turadi. Brauzerga tahlil natijalari uzatiladi; model va broker sirlarini brauzer olmaydi. '+c('next','fastapi','postgres','celery'))
fig('architecture.png','1-rasm. AegisRE ma’lumot oqimi va ishonch chegaralari. Chizma loyiha kodidan tuzilgan; tashqi illyustratsiya emas.')
p('Namuna SHA-256 orqali identifikatsiya qilinadi, tahlil esa alohida identifikatorga ega. Bir xil APK qayta tahlil qilinsa yangi ish va yangi hisobot versiyasi yaratilishi mumkin. Dinamik kuzatuv va avtomatik AI izohi aynan tegishli tahlil hamda runtime ishiga bog‘lanadi. Bu eski AI xulosasi yangi dinamik natija o‘rnida ko‘rinib qolishining oldini olish uchun zarur.')
table('Mantiqiy obyektlar',['Obyekt','Saqlanadigan mazmun','Muhim bog‘lanish'],[['Sample','Xesh, o‘lcham, karantin yo‘li, workspace','Bir yoki ko‘p Analysis'],['Analysis / Stage','Bosqich, holat, vaqt, diagnostika','Sample → Evidence'],['Evidence','Strukturali fakt, joy, vosita, cheklov','Analysis va manba joyi'],['Provider observation','Xesh bo‘yicha javob va vaqt','Sample; provayder siyosati'],['Sandbox task','Muhit, kuzatuv, reset, instrumentatsiya','Sample / Analysis'],['AI investigation','Dalil IDlari, gipoteza, cheklov','Analysis va aniq runtime'],['Report','PDF/HTML/JSONning versiyali nusxasi','Tegishli dalil va AI holati']])
sub('4.1. Oddiy foydalanuvchi ish oqimi')
p('Foydalanuvchi APK yuklaydi. Server format va hajmni tekshiradi, faylni karantinga yozadi, statik ishlarni rejalashtiradi. Interfeys bosqich nomi va bajarilish holatini ko‘rsatadi. Ruxsat va sozlamalar mavjud bo‘lsa, Android VM tahlili avtomatik davom etadi. Runtime yakunlangach yoki xato bilan tugagach, AI mavjud dalillarni sharhlaydi va hisobot tayyorlanadi. Oddiy tahlil uchun foydalanuvchidan modelga alohida savol yuborish talab etilmaydi.')
p('Progress qiymati bosqichning ish oqimidagi o‘rnini bildiradi; u qolgan vaqtning aniq bashorati emas. AI navbatda turgan, vosita ishlamagan yoki qamrov tugamagan holatlar “hammasi toza” degan xulosaga aylantirilmaydi. Runtime va tashqi reputatsiya uchun tegishli rozilik hamda workspace siyosati saqlanadi.')
h('5. Statik tahlil metodologiyasi')
table('Sakkiz asosiy bosqich',['Bosqich ID','Vazifa','Natija'],[['metadata','Fayl identifikatsiyasi, hajm va xesh','Namuna metama’lumoti'],['antivirus','ClamAV tekshiruvi','Signatura yoki cheklov'],['android','Manifest, DEX, resurslar, API va yashirish belgilari','Android dalillari va learned natija'],['strings','Cheklangan matn ajratish','Manbali satrlar'],['indicators','URL, domen va boshqa indikatorlar','Nomzod indikatorlar'],['yara','Mahalliy va pinlangan qoidalar','Qoida mosliklari'],['heuristics','Kod korrelyatsiyasi va tanlangan deep tahlil','Topilma va qamrov'],['score','Dalil hissalarini birlashtirish','Deterministik ball']])
p('Androguard manifest, resurs va DEX tuzilmasini ajratish uchun ishlatiladi. Manifestdagi mantiqiy qiymat resurs identifikatori orqali berilgan bo‘lsa, turli konfiguratsiyalardagi yechimlar solishtiriladi; mos kelmagan qiymat noma’lum holat sifatida saqlanadi. Bir resursni o‘qishdagi xato butun APKni “toza” deb chiqarishga yoki barcha qolgan dalillarni yo‘qotishga olib kelmasligi kerak. '+c('androguard'))
sub('5.1. Kod bog‘lanishlari va registr dalillari')
p('Mahalliy tahlil ayrim aniq metod chaqiruvlarini va modellashtirilgan asinxron callbacklarni birlashtiradi. Registrlar orqali cheklangan qiymat kuzatuvi satr yoki obyektning qaysi joyda ishlatilganini aniqlashtiradi. Shubhali APIlar turli aloqasiz metodlarda borligi ularni bitta ma’lumot oqimi deb e’lon qilishga yetarli emas. Shu sababli manba, metod, offset va dalil turi saqlanadi.')
p('So‘nggi tuzatishda field qiymatini izlash uchun saqlanadigan registr joylari chegarasi 128 dan 4096 ga oshirilgan. Yo‘l tahlilidagi metod joylari chegarasi 160 dan 8192 ga oshirilgan. Teskari yetib borish tekshiruvi ayni grafda maqsadga yetolmaydigan shoxlarni chiqarib tashlaydi; keyingi 7 metod chuqurligi, 1500 ko‘rilgan tugun va 32 boshlang‘ich ildiz chegaralari saqlangan. Bu o‘zgarish ko‘proq qonuniy kodni tekshirishga yordam beradi, lekin cheksiz yoki to‘liq tahlilni bermaydi.')
sub('5.2. Qoidalar, indikatorlar va obfuskatsiya')
p('Quark/DexTrace xatti-harakat belgilarini chiqarishga yordam beradi. Pinlangan Quark qoidalar to‘plamida 280 qoida mavjud; bu barcha 280 qoida har bir APKda to‘liq ishladi yoki zararli xatti-harakatni isbotladi degani emas. APKiD packer, himoyalash va tahlilga qarshi belgilarga oid qo‘shimcha signal beradi. Oddiy build fingerprint yoki kutubxona artefakti bilan zararli payload farqlanadi. '+c('quark','quarkrules','apkid'))
p('ClamAV va YARA ma’lum signaturalarga qo‘shimcha tekshiruvdir. Tarixiy Android YARA fayllari reviziya va xesh bilan saqlangan. Test fixture tegli qoidalar real ballga kiritilmaydi. URL yoki domen ajratilishi tarmoq ulanishi kuzatilganini anglatmaydi; kod ichidagi URL avtomatik ravishda C2 deb nomlanmaydi va server undan ma’lumot olishga urinmaydi. '+c('clamav','yarax','yararules'))
h('6. Chuqur tahlil: FlowDroid va Ghidra')
p('Tezkor tekshiruvda hal bo‘lmagan sezgir yoki native yo‘llar uchun FlowDroid va Ghidra tanlab ishga tushiriladi. Bundan tashqari, SHA asosidagi deterministik 1/20 audit yo‘naltirishda o‘tkazib yuborilgan holatlarni ham tekshirishga xizmat qiladi. Audit xeshdan tanlash uchun foydalanadi; xeshni zararli oilaga bog‘laydigan yangi signatura yaratmaydi. Ushbu chuqur topilmalar joriy implementatsiyada bevosita raqamli ball qo‘shmaydi.')
p('FlowDroid 2.15.1 Androidga oid manba–qabul qiluvchi oqimlarni model doirasida izlaydi. Uning natijasi tahlil modeli, callbacklar, kutubxona xulosalari va vaqt budjetiga bog‘liq. Oqim topilsa ham haqiqiy tarmoq uzatishi, rozilik yo‘qligi yoki zararli niyat avtomatik isbotlanmaydi. Ghidra 12.1.4 esa tanlangan mahalliy kutubxonalardan JNI va dekompilyatsiya dalillarini chiqaradi. '+c('flowdroid','ghidra'))
table('Chuqur tahlilning amaldagi chegaralari',['Qism','Chegara / siyosat','Hisobotga ta’siri'],[['Deep APK','40 MiB gacha','Kattaroq APKda cheklov saqlanadi'],['FlowDroid tashqi vaqt','120 soniya standart budjet','Timeout salbiy natija emas'],['FlowDroid Java','1536 MiB heap, 4096 MiB jarayon xotira chegarasi','Resurs tugashi qamrov kamchiligi'],['FlowDroid natija XML','8 MiB va xavfli XML konstruksiyalariga tekshiruv','Buzuq yoki yo‘q natija noaniq'],['Native tanlov','Ko‘pi bilan 2 kutubxona, har biri 8 MiB gacha','Qolgan native kod qamrab olinmagan'],['Native vaqt','Har bir kutubxonaga 60 soniya tashqi limit','Qisman natija alohida ko‘rsatiladi'],['Keshlash','APK, reja, vosita fingerprinti va sozlamalar','Boshqa konfiguratsiya natijasi ko‘r-ko‘rona olinmaydi']])
p('FlowDroid chiqishidagi bo‘sh MissingSummaries/Classes elementi endi yo‘q kutubxona xulosalari bor degan noto‘g‘ri ogohlantirishga sabab bo‘lmaydi. Biroq mos manba/qabul qiluvchi ildizi topilmagani sabab propagatsiya boshlanmagan bo‘lsa, natija hanuz noaniq hisoblanadi. XML yo‘qligi ham “oqim yo‘q” degan dalil emas. Ushbu farqlar ayniqsa katta bezarar ilovalarning qamrovini to‘g‘ri ko‘rsatishda muhim.')
h('7. Izolyatsiyalangan dinamik tahlil')
p('APK bajarilishi x86_64 Android virtual qurilmasida, Docker va KVM bilan chegaralangan muhitda amalga oshiriladi. API28 yoki API36 tasviri APKning SDK talabiga qarab tanlanadi; 36 dan yuqori talab qo‘llab-quvvatlanmaydi. Worker Docker soketini olmaydi: cheklangan buyruqlarni alohida broker bajaradi. Konteyner uchun tashqi tarmoq o‘chirilgan, root filesystem faqat o‘qishga berilgan, capabilitylar tushirilgan va no-new-privileges qo‘llangan. '+c('android','docker'))
fig('dynamic.png','2-rasm. Har bir ssenariy yangi Android holatidan boshlanadi. Sintetik HTTP — shartli bosqich; tashqi C2ga ulanish berilmaydi.')
table('Dinamik ssenariylar',['Ssenariy','Nima kuzatiladi','Nazorat'],[['Baseline','O‘rnatish, ishga tushirish, log va fayl o‘zgarishlari','Yangi boot, test fayllari xeshi'],['Sintetik HTTP','Lokal serverning belgilangan javobiga munosabat','Faqat {} JSON; tashqariga forward yo‘q, CONNECT rad'],['Instrumentatsiya','Tanlangan API, URL, shifr yechish, xotira DEX va taymer voqealari','Yangi boot, Frida hooklar, real kuzatuv vaqti']])
p('Har bir bosqichda document.txt, report.pdf va photo.jpg kabi sun’iy sinov fayllari yaratiladi va avvalgi/keyingi xeshlar solishtiriladi. UIAutomator ko‘pi bilan to‘rtta mos, faol target vidjetni bosadi; bu to‘liq foydalanuvchi ssenariylarini qamrab olmaydi. Shared-storage tayyorligi uchun 30 soniyali chegaralangan yozish sinovi qo‘shilgan: boot tugashi haqidagi signal /sdcard/Download yozishga tayyorligini o‘z-o‘zidan isbotlamaydi.')
sub('7.1. Instrumentatsiya va anti-analysis kuzatuvi')
p('Frida tanlangan Java APIlari orqali shifrdan chiqqan byte massivlar, xotiradagi DEX yuklash, URL yaratish, buyruq bajarishga urinish va ayrim debugger tekshiruvlarini kuzatadi. Ayrim 5 soniyadan uzun kutishlar 2 soniyagacha qisqartiriladi, bunday aralashuvlar soni cheklangan va jurnalda qayd etiladi. Bu barcha taymerlarni, native kutishlarni yoki barcha anti-emulator mexanizmlarini chetlab o‘tish usuli emas. '+c('frida'))
p('Izolyatsiya budjeti 6 GiB xotira, 2 CPU va 512 jarayon identifikatori bilan chegaralangan. Instrumentatsiyada guest SELinux holati o‘zgartirilishi mumkin; bu tahlil muhitini real telefonnikidan farqlantiradi. ARM-only native kod, jonli SIM, haqiqiy C2 buyruqlari, autentifikatsiya ortidagi funksiyalar va uzoq muddatli yashirin yo‘llar ushbu kuzatuv bilan to‘liq tekshirilmaydi.')
sub('7.2. Muvaffaqiyatsiz tezlashtirish tajribasi')
p('Emulator holat nusxasidan qayta foydalanish sinab ko‘rilgan, ammo ikkinchi yuklashda grafik holat buzilishi kuzatilgan. Shu sababli ishlab turgan yo‘l alohida cold bootlarga qaytarilgan. Nusxa tiklash Androidda mavjud imkoniyat bo‘lsa ham, aniq mahalliy konfiguratsiyadagi muvaffaqiyatsiz tajriba tezlashtirish yutug‘i sifatida ko‘rsatilmaydi. '+c('snapshot'))
h('8. Xavf balli, qaror va noaniqlik')
p('Koddagi 6-android-learned formulasi dalil hissalarini yig‘ib, natijani 100 bilan chegaralaydi. Bu saralash balli bo‘lib, “APKning zararli bo‘lish ehtimoli” emas. Bir xil korrelyatsiya IDsi va bir xil YARA qoidasi takror hisoblanmaydi; antivirusning birinchi aniqlashi ballga kiradi. Bir-biriga bog‘liq dalillar bo‘lishi mumkinligi uchun bu yig‘indini mustaqil ehtimollar sifatida talqin qilish mumkin emas.')
code('S = min(100, 75·I_ML + 85·I_katalog + 85·I_AV + Σ h_i + 20·N_YARA)\nI_ML = 1, agar model detected=true va status completed yoki limited bo‘lsa.\nS_mustaqil = min(100, 75·I_ML + Σ h_i).')
table('Ballning manbalari',['Manba','Hissa','Izoh'],[['LightGBM musbat','75','Model chegarasi 0.506; kalibrlanmagan chiqish'],['Ma’lum zararli xesh katalogi','85','Aniq SHA mosligi'],['Antivirus aniqlashi','85','Birinchi aniqlash'],['Mustaqil statik korrelyatsiya','Qoidada berilgan hᵢ','Takror ID bir marta'],['YARA','Har bir noyob qoida uchun 20','Fixture tegli qoidalar chiqariladi'],['LLM / deep dalil','0 raqamli ball','Izoh, qamrov yoki analyst reviewga ta’sir qilishi mumkin']])
p('Qaror alohida assurance siyosati bilan chiqariladi: antivirus musbat yoki S ≥ 70 bo‘lsa karantinda saqlash; 20 ≤ S &lt; 70 bo‘lsa mutaxassis ko‘rigi; S &lt; 20 va qamrov kamchiligi bo‘lsa noaniq; qolgan holatda bajarilgan tekshiruvlarda aniqlash yo‘q. Ayrim dalilli AI gipotezalari ko‘rik zaruratini oshirishi mumkin, lekin musbat aniqlashni bekor qilmaydi. safe_to_install maydoni false bo‘lib qoladi.')
note('Hisobotdagi 0/100 “0% xavf” degani emas. Namuna zararliligi, tekshiruvning to‘liqligi va tizimning benchmark sifati uch xil tushunchadir. Ushbu loyiha uchun 90–98% mustaqil ishonchlilik tasdiqlanmagan.')
h('9. Tashqi reputatsiya va ma’lumot maxfiyligi')
p('Tashqi reputatsiya qatlamida CIRCL hashlookup, VirusTotal fayl ma’lumoti va MalwareBazaar metama’lumotlari ko‘zda tutilgan. Ular teng vazifali emas: xeshning ma’lum katalogda mavjudligi, AV konsensusi va mahalliy zararli katalog mosligi turli dalillardir. Natija topilmagani noma’lum holat bo‘lib, xavfsizlik tasdig‘i hisoblanmaydi. '+c('circl','vt','bazaar'))
p('Tashqi so‘rovlar faqat sozlama, workspace siyosati va rozilik imkon berganda yuboriladi. APKning o‘zi yuklanmaydi; xesh bo‘yicha so‘rov ishlatiladi. Provayder manzillari oldindan belgilangan. Namuna ichidan topilgan URLlarga so‘rov berilmaydi. OFFLINE_MODE yoqilgan, kalit yo‘q yoki servis cheklovi mavjud holat hisobotda mavjud emas yoki ishlamadi deb ko‘rsatilishi kerak.')
p('MalwareBazaarning ommaviy metama’lumot eksportidan mahalliy APK SHA-256 katalogi tuziladi. Atomik almashtirish eski ishlaydigan katalogni muvaffaqiyatsiz yuklama bilan buzmaslik uchun qo‘llanadi. Eksport xeshi va import vaqti saqlanadi; 72 soatdan eski, yo‘q yoki buzilgan katalog qamrov ogohlantirishini keltiradi. Bu servislar talablarining doimiy mavjudligi yoki barcha tashqi APIlar har bir o‘rnatishda sozlanganini anglatmaydi.')
h('10. LightGBM detektori: ma’lumotlar va o‘qitish')
sub('10.1. Ma’lumotlar kartasi va kelib chiqishi')
p('Amaldagi lamda-semantic-2023-v1 modeli lokal o‘qitilgan LightGBM modelidir. U 621 ta ikkilik semantik belgidan foydalanadi: ruxsatlar, Android API chaqiruvlari, qurilma imkoniyatlari va intent belgilari. Antivirus hukmi, oila nomi, fayl xeshi va reputatsiya modelning kirish belgisi emas. Modelning o‘zi matn shaklida saqlanadi va inferensiya oldidan xeshi tekshiriladi.')
p('Manba — IQSeC-Lab/LAMDA, reviziya ad9614bdd5556767f97ced2fce797c2f06408ebf. Olingan fayllar 2013, 2014 va 2016–2025 yillarni qamrab oladi; 2015-yil fayli yo‘q. 24 ta Parquet fayl va bitta feature_mapping.csv uchun aniq havola, SHA-256, loyiha split’i va qabul qilingan qatorlar soni ilovadagi CSVda berilgan. Ma’lumotlar kartasi MIT litsenziyasini ko‘rsatadi; bundan barcha APKlar yoki tashqi kontentga bir xil qayta tarqatish huquqi kelib chiqmaydi. '+c('lamda'))
p('Yorliq siyosatida VirusTotal bo‘yicha 0 aniqlash bezarar, kamida 4 aniqlash zararli sifatida qabul qilingan; oraliq noaniq yorliqlar chiqarilgan. Demak, signatura natijalari runtime belgi sifatida modelga berilmasa ham, o‘qitish yorliqlari AV asosida hosil qilingan. “Signaturaga bog‘liq bo‘lmagan ball” iborasi yorliqlarning AVdan butunlay mustaqilligini anglatmaydi.')
sub('10.2. Ajratish, takrorlar va ma’lumot sizib o‘tishi')
p('Loyiha split’i yil bo‘yicha qayta tuzilgan: 2023-yilgacha o‘qitish, 2024 validatsiya va 2025 test. Upstream fayllaridagi train/test nomlari aynan loyiha ajratishi emas: bir yilning ikkala fayli ham o‘sha yilga belgilangan bitta loyiha guruhiga kiritilgan. Mahalliy ma’lum 29 APK xeshi chiqarish ro‘yxatiga yozilgan; kirish hisobida mos kelgan uch qator 2017 train faylidan chiqarilgan.')
table('O‘qitish korpusining mahalliy hisoblari',['Ko‘rsatkich','Qiymat'],[['O‘qitishga qabul qilingan qatorlar','915 288'],['Noyob, zid bo‘lmagan belgi vektorlari','517 089'],['Zid yorliqli vektorlar chiqarilgan','2 805'],['Model belgilari','621'],['Validatsiya: 2024','48 427 = 794 zararli + 47 633 bezarar'],['Test: 2025','44 663 = 23 zararli + 44 640 bezarar'],['Yangi vektorli 2025 kichik guruhi','34 691 = 14 zararli + 34 677 bezarar']])
p('Muhim cheklov: upstream belgi lug‘ati va dispersiya bo‘yicha tanlash barcha yillardan, shu jumladan 2025-yildan foydalanilgan holda tayyorlangan. Shuning uchun test yili model fittingiga kiritilmagan bo‘lsa ham, belgi fazosi orqali kelajak axboroti sizib o‘tishi ehtimoli bor. Oilalar va ilova avlodlari yillar o‘rtasida takrorlanishi mumkin. Ushbu tajriba qat’iy toza temporal yoki ilgari ko‘rilmagan oilalar kafolati emas.')
fig('training.png','3-rasm. LAMDAning loyiha bo‘yicha vaqt ajratishi. Asl fayl nomlaridagi train/test belgisi qayta ajratishdan ustun emas; belgi lug‘ati barcha yillardan kelgan.')
sub('10.3. Model parametrlari va tanlash qoidasi')
table('LightGBM parametrlari',['Parametr','Qiymat'],[(k,v) for k,v in T['parameters'].items() if k!='verbosity']+[['fit_iterations',T['fit_iterations']],['threshold',M['threshold']],['model_version',M['version']]])
p('Validatsiyada recallni maksimal qilish, noto‘g‘ri musbat ulushini 0,5% dan oshirmaslik, spetsifiklikning Wilson 95% pastki chegarasini kamida 99% saqlash va thresholdni 0,5 dan pastga tushirmaslik mezonlari ishlatilgan. Tanlangan chegara 0,506. Bu tanlov validatsiya to‘plamiga moslangan bo‘lib, yangi yil yoki real mijoz trafikida ayni xato ulushini kafolatlamaydi.')
p('Model vazni SHA-256: '+M['model_sha256']+'. Paketlangan API–ruxsat xaritasi SHA-256: '+M['mapping_sha256']+'. Mos belgi ajratgich ikkita haqiqiy APKda 621/621 belgining tengligi bilan tekshirilgan. Bu foydali parity tekshiruvi, ammo barcha Android versiyalari va barcha APKlar uchun ekvivalentlik isboti emas.')
sub('10.4. Temporal va muqobil baholashlar')
model_rows=[]
for key,label in [('validation','2024 validatsiya'),('temporal_test_2025','2025 test'),('novel_vector_test_2025','2025 yangi vektor')]:
    v=M['evaluation'][key];model_rows.append([label,f'{v["true_positives"]}/{v["malware"]}',f'{v["recall"]*100:.2f}%',f'{v["false_positives"]}/{v["benign"]}',f'{100*v["false_positives"]/v["benign"]:.3f}%'])
table('Faqat o‘rganilgan modelning xususiyat vektorlari bo‘yicha natijasi',['Guruh','TP / zararli','Recall','FP / bezarar','FPR'],model_rows)
p('2025-yil testida 23 ta zararli yozuvdan bittasi aniqlangani umumiy aniqlik foizining sinf nomutanosibligi bilan chalg‘itishi mumkinligini ko‘rsatadi. Bezarar yozuvlar juda ko‘p bo‘lganligi sabab oddiy accuracy yuqori ko‘rinishi mumkin, holbuki zararli sinf bo‘yicha recall 4,35% bo‘lib qoladi. Yangi vektorli zararli guruhda natija 0/14; ilgari ko‘rilmagan oila kichik guruhida 1/16. Shu sababli bu model yagona detektor vazifasini bajarmaydi.')
p('Alohida grouped-semantic tajribada 38 067/60 746 zararli vektor aniqlangan va 611/95 731 bezarar vektor musbat bo‘lgan. Full-feature tajribada bu qiymatlar 32 049/52 450 va 451/95 340. Bu muqobil ajratishlar, boshqa maxrajlar va boshqa nomzodlardir; ular amaldagi model bilan yangi ansambl sifatida ishga tushirilmagan. Ko‘proq musbat chiqaradigan yumshoq threshold noto‘g‘ri ogohlantirishlar sabab rad etilgan; salbiy tajriba JSONi ilovada saqlanadi.')
sub('10.5. Qo‘llanish chegarasi')
p('Model fayli buzilgan, DEX chaqiruvlari olinmagan yoki tanilgan belgilar yetarli bo‘lmagan holatda qat’iy salbiy hukm berilmaydi. Qisman tekshiruv alohida holat sifatida qoladi; manfiy model chiqishi musbat AV yoki katalog dalilini bekor qilmaydi. Shifrlash, native-only kod, refleksiya, keyin yuklanadigan payload va taqsimot o‘zgarishi bu model uchun asosiy cheklovlardir.')
h('11. LLMning amaldagi roli va dalilni sharhlash')
p('Amaldagi generativ model — mahalliy Ollama orqali ishlaydigan qwen3:4b. Uning vazifasi dalillarni qisqa tushuntirish, ehtimoliy zararli va qonuniy izohlarni ajratish hamda keyingi tekshiruvni ko‘rsatishdir. U barcha APK kodini cheksiz kontekstda ko‘rmaydi, yangi buyruqlarni bajarishga ruxsat olmaydi va raqamli xavf ballining egasi emas. '+c('qwen','ollama'))
p('Statik ajratgich ustuvor Dalvik metod parchalarini manba DEX, metod imzosi, offset va chiqarib qoldirilgan instruksiyalar soni bilan saqlaydi. LLMga cheklangan metodlar, URL bog‘lanishlari va mavjud bo‘lsa runtime voqealari beriladi. Tanlashdagi maqsad ilovaning o‘z kodi bilan SDK shovqinini farqlash, lekin SDKga o‘xshash nomli paketni tekshirishdan ozod qilmaslikdir. Xom payload baytlari o‘rniga xesh, tur va tekshirilgan tavsif ishlatiladi.')
table('AI gipotezasi shakli',['Maydon','Talab'],[['lead_id / dalil IDlari','Faqat server bergan ruxsat etilgan manbalar'],['reasoning','Dalilga tayangan qisqa ehtimoliy izoh'],['benign_alternative','Qonuniy ishlatilishning ehtimoliy izohi'],['verification','Gipotezani tekshirish uchun aniq keyingi qadam'],['Cheklov','Statik reference bajarilish yoki haqiqiy ma’lumot uzatish isboti emas']])
p('Shifrlangan kodning bajarilishi yoki kechiktirilgan sezgir ish kabi ayrim kategoriyalar uchun tegishli API guruhlari bir metodda bo‘lishi talab qilinadi. Ruxsat yoki URLning o‘zi kod dalilini almashtirmaydi. Sxema, manba IDsi va minimal dalil tipi tekshiriladi; erkin matnning har bir semantik da’vosi formal isbotlanmaydi. Model noto‘g‘ri sababiy bog‘lanish yoki ortiqcha xulosa chiqarishi mumkin.')
p('AI izohi bo‘lmasa, rad etilsa yoki timeout bo‘lsa, tahlil o‘rniga ijobiy xulosa yozilmaydi. Oddiy API mavjudligiga asoslangan gipoteza informatsion bo‘lib qoladi; ayrim hal qilinmagan yuklash yoki ma’lumot–tarmoq kombinatsiyasi mutaxassis ko‘rigini talab qilishi mumkin. Bu farq LLMni “bosh hakam” qilishdan ko‘ra uning xatosi zararini cheklashga xizmat qiladi.')
h('12. Qwen3-4B LoRA tajribasi: to‘liq metodologiya')
sub('12.1. Nima o‘qitilgan va nimada o‘qitilgan?')
p('Bazaviy checkpoint Qwen/Qwen3-4B, reviziya 1cfa9a7208912126459214e8b04321603b3df60c. Apache-2.0 model kartasi va manba havolasi bibliografiyada keltirilgan. Tajriba LAMDAning millionlab vektorlarini LLMga o‘qitmagan: u alohida, mahalliy tuzilgan 38 ta cheklangan dalilni sharhlash misolidan foydalanadi. Bazaviy modelning dastlabki pretraining korpusi bu loyiha tomonidan qayta tuzilmagan; mavjud lokal yozuvlar uning to‘liq fayl ro‘yxatini bermaydi. '+c('qwen'))
table('LLM pilot ma’lumotlar kartasi',['Ko‘rsatkich','Qiymat'],[['Jami misol','38'],['Train / validation / test','22 / 4 / 12'],['Haqiqiy APK dalil parchasi','17 — bu noyob APK soni emas'],['Sintetik misol','21'],['Annotatsiya','Codex tuzgan; mustaqil ekspert gold label’i emas'],['Vazifa','Cheklangan dalilni sharhlash; APK klassifikatsiyasi emas'],['Full-context baholash','Testdagi ayni ikki APK; qo‘shimcha mustaqil namuna emas'],['Dataset SHA-256',L['dataset']['sha256']]])
p('Train guruhiga Dendroid, xHelper va Fossify Calculator parchalari; validatsiyaga fake_bankers; testga xbot, benews va SECUSO QR Scanner parchalari kiritilgan. Har bir guruh sintetik misollar bilan to‘ldirilgan. Aniq APK, oila va aynan bir xil dalil splitlar orasida ajratilgan bo‘lsa ham, umumiy Android APIlari va tushunchalar takrorlanadi. APKlar oldin ishlab chiqish jarayonida ko‘rilgan; bu tegilmagan mustaqil benchmark emas. Asl JSONL fayllari lokal loyiha fayllaridir, ular uchun ommaviy nashr havolasi mavjud deb da’vo qilinmaydi.')
sub('12.2. O‘qitish arxitekturasi va parametrlari')
p('CPUda FP32 hisoblash bilan 36 transformer blokining oxirgi ikki blokidagi q, k, v, o, gate, up va down proyeksiyalariga rank 8, alpha 16 LoRA qo‘llangan. Bazaviy vaznlar muzlatilgan; 917 504 parametr o‘qitilgan. Muzlatilgan dastlabki 34 blokning oraliq chiqishi keshlangan. Keshlangan va oddiy hisoblashning yo‘qotish hamda gradient tengligi tekshirilgan; real 4B tekshiruvda qayd etilgan maksimal farq 0 bo‘lgan. '+c('lora','peft'))
table('LoRA o‘qitish konfiguratsiyasi',['Parametr','Qiymat'],[['Bazaviy parametrlar','4 023 385 600'],['O‘qitiladigan parametrlar','917 504'],['Bloklar / rank / alpha','Oxirgi 2 / 8 / 16'],['Epoch / optimizer qadami','3 / 66'],['Optimizer / peak learning rate','AdamW / 0.00008'],['Jadval / seed','Warmup + cosine / 20261020'],['Kontekst chegarasi / CPU thread','2304 / 6'],['Tanlangan checkpoint','3-epoch, validatsiya mean-example loss bo‘yicha'],['O‘qitish va bog‘liq hisoblash','1516.09 s; yuklash, eksport va generatsiya alohida'],['Torch / Transformers / PEFT','2.8.0+cpu / 4.56.2 / 0.17.1'],['Accelerate / Safetensors','1.10.1 / 0.6.2']])
p('Loss faqat assistant yakuniy javobi tokenlari va EOS uchun hisoblangan; kirish matni shu maqsadga kiritilmagan. Uzun kontekstni yashirin kesib tashlashga yo‘l qo‘yilmagan. O‘qitish checkpointi test generatsiyasi asosida tanlanmagan. Kichik ma’lumotda pastroq loss ko‘pincha berilgan yozish shakliga yaxshiroq moslashishni bildiradi, zararli dastur topish qobiliyatini emas.')
sub('12.3. Eksport va serving nazorati')
p('Adapterda 28 LoRA tensori o‘zgargan. Birlashtirilgan dense modelda 34 va 35-bloklardagi 14 tensor o‘zgargan, 384 tensor o‘zgarishsiz qolgan. Safetensorsdan GGUFga eksportda Q4_K_M tanlangan, o‘qitilgan bloklar FP16, bir o‘lchamli norm tensorlari FP32 saqlangan. Bazaviy taqqoslash modeli ham ayni aniqlik siyosati bilan eksport qilingan. Konvertor reviziyasi 1ba568c5ad5c6c718984bd2bf4e7c71485b706f9. '+c('llamacpp'))
p('Chat shablonidagi farqlar alohida tekshirilgan: Ollama va Hugging Face thinking bloklari hamda yangi qatorlar moslashtirilgan aliaslar uchun 40 promptda bayt darajasida tenglik tekshiruvi bajarilgan. Bu nazorat natija yaxshilanmaganini shablon farqi bilan tushuntirib qo‘ymaslik uchun kerak. JSON grammatikasiga mos javob yoki haqiqiy manba IDsi javobdagi semantik talqinning to‘g‘riligini o‘z-o‘zidan isbotlamaydi.')
h('13. LoRA natijalari va rad etilgan joriy etish')
table('Bazaviy va moslashtirilgan LLM taqqoslanishi',['Ko‘rsatkich','Bazaviy','LoRA','Talqin'],[['Validatsiya mean-example NLL','2.9435','1.4482','Maqsad matniga yaqinlashgan'],['Test mean-example NLL','2.4771','1.1363','Aniqlash accuracy’si emas'],['Parcha kategoriyasi mosligi','10/12','10/12','Yaxshilanish yo‘q'],['Original serving, full-context','1/2','1/2','Yaxshilanish yo‘q'],['Moslashtirilgan serving, full-context','1/2','0/2','Kichik testda yomonlashgan'],['Ishlab turgan modelga o‘tkazish','qwen3:4b saqlangan','Rad etilgan','Model vaznlari almashtirilmagan']])
fig('lora.png','4-rasm. LoRAda loss kamayishi va kategoriyalash natijasi. Turli o‘lchovlar alohida o‘qlarda berilgan; loss aniqlash foizi emas.')
p('Model bezarar AndroidX MultiDex va accessibility yordamchi kodida ortiqcha shubhali izohlar berishda davom etgan. Moslashtirilgan full-context xbot javobida SMS dalili o‘tkazib yuborilgan; alohida metodlar orasida isbotlanmagan oqim xulosalari kuzatilgan. FP32 grammatikasiz qisqa sinovda ham bezarar misol bo‘yicha ortiqcha izoh kuzatilgani muammoni faqat kvantlashga yuklashga asos bermaydi.')
p('Ish oqimiga moslik tekshiruvida Dendroid bo‘yicha karantin, runtimega bog‘lanish va manba IDlari saqlangan. Ammo bu namuna train guruhida bo‘lgan va matnda kechikish sababiga oid asossiz talqin qolgan; ushbu sinov mustaqil detection bahosi emas. Keyingi serving siyosati uchta metodlararo targetni chiqarib tashlashni ko‘zlagan, biroq v1 tajribasidan keyin yangi vazn o‘qitilishi bajarilgan deb hisoblanmaydi.')
note('Xulosa: haqiqiy fine-tuning bajarilgan, lekin foyda isbotlanmagani uchun asosiy tizimga qo‘yilmagan. AegisREning amaldagi LLMi malware bazasida muvaffaqiyatli maxsus o‘qitilgan model sifatida reklama qilinmasligi kerak.')
h('14. Eksperiment dizayni va metrikalar')
p('Oxirgi qayta sinov to‘plami 145 APKdan iborat: 110 zararli yorliqli va 35 bezarar yorliqli namuna. Korpus bir necha oldingi guruhdan yig‘ilgan; xatolar tahlil qilinganidan keyin ularning barchasi ishlab chiqish regressiya ma’lumotiga aylangan. Bir paytlar holdout deb yozilgan manifest nomi shu namunaning hozir ham mustaqil test ekanini anglatmaydi. MalEval, tarixiy Android malware repozitoriysi va rasmiy ochiq kodli ilova relizlari kelib chiqish manbalaridir.')
p('Malware batchida chuqur FlowDroid/Ghidra ishlari o‘chirilgan, chunki tekshiruvning maqsadi mavjud statik ball saqlanishini tekshirish bo‘lgan. Bezarar batchda chuqur tekshiruv yoqilgan. Demak, bu ikki batchdan barcha imkoniyatlari bir xil yoqilgan end-to-end confusion matrix chiqarish metodologik jihatdan to‘g‘ri emas. Runtime va AI bu 110 namunalik recall denominatoriga kirmaydi.')
code('Recall = TP / (TP + FN)\nFPR = FP / (FP + TN)\nSpetsifiklik = TN / (TN + FP)\nQamrov = yakunlangan tekshiruvlar soni / jami namunalar\nUshbu regression hisobotida o‘tkazib yuborish va abstention recall maxrajidan chiqarilmaydi.')
p('Bu yerda TP — zararli yorliqli va balli kamida 70 bo‘lgan namuna; FP — bezarar yorliqli, ammo balli kamida 70 bo‘lgan namuna. Qamrovi yetarli bo‘lmagan salbiy natijalar alohida abstention sifatida saqlanadi. “Yuqori xavfli ogohlantirish yo‘q” va “to‘liq tekshirilib bezarar deb tasdiqlandi” o‘rtasidagi farq yo‘qotilmaydi. Barcha yorliqlar mustaqil ekspertlar tomonidan qayta tasdiqlanmagan.')
sub('14.1. Ishonch oralig‘i')
p('Binar ulushlar uchun Wilsonning 95% intervali ishlatilgan. p = x/n, z = 1,96 bo‘lsa, markaz (p + z²/2n)/(1 + z²/n), yarim kenglik z·√(p(1−p)/n + z²/4n²)/(1 + z²/n) shaklida hisoblanadi. Interval kichik korpusdagi tasodifiy noaniqlikni bildiradi; namuna tanlashdagi og‘ish, qayta sozlash yoki noto‘g‘ri yorliqni tuzatmaydi.')
p('0/35 yuqori xavfli noto‘g‘ri musbat kuzatilgani xatolik ehtimoli nol ekanini isbotlamaydi. Wilson ikki tomonlama 95% intervalining yuqori chegarasi taxminan 9,9% bo‘ladi. Bundan tashqari, ko‘p APK noaniq holatda qolgan. Shuning uchun 0 FP natijasi butun tizimni 100% ishonchli deb atashga asos emas.')
h('15. Oxirgi regressiya natijalari')
table('2026-10-23 statik ball regressiyasi',['Baholash','Natija','Ulush','95% Wilson'],[['Birlashtirilgan malware aniqlash','92/110','83.64%','75.61–89.39%'],['AV/YARA/katalog hissalarisiz','87/110','79.09%','70.57–85.64%'],['Birlashtirilgan ball bo‘yicha o‘tmagan','18/110','16.36%','Miss yoki abstention'],['Signatura hissalarisiz o‘tmagan','23/110','20.91%','Miss yoki abstention'],['Bezarar yuqori xavfli ogohlantirish','0/35','0% kuzatilgan','Nol populyatsion xato isbotlanmagan']])
fig('regression.png','5-rasm. Ilgari ishlatilgan 110 zararli APKda aniqlash. Ko‘k — thresholdga yetgan, kulrang — yetmagan. Bu mustaqil mahsulot accuracy’si emas.')
p('Avvalgi musbat namunalardan birortasi yangi statik ball bo‘yicha yo‘qotilmagan. Model vaznlari va 70 ballik chegara o‘zgartirilmagan; namuna xeshi, paket nomi, malware oilasi yoki domeniga mos yangi maxsus allowlist/signatura kiritilmagan. Ushbu natija umumiy parser va graf tuzatishlari mavjud signallarni saqlaganini bildiradi.')
misses=[s for s in E['samples'] if s['label']=='malware' and s['score']<70]
table('Birlashtirilgan ball 70 ga yetmagan namunalar',['Oila / yorliq','SHA-256 boshi','Ball','Holat'],[[s['family'],s['sha256'][:16],s['score'],'Qamrov yetarli' if s['analysis_complete'] else 'Qamrov cheklangan'] for s in misses])
p('Jadvaldagi qisqa xesh faqat o‘qish qulayligi uchun; barcha to‘liq SHA-256, ball, manba havolasi, vaqt va coverage_warnings qiymati apk_145_natija_va_manbalar.csv faylida berilgan. Ushbu 18 holat sabablarini tahlil qilish foydali, biroq ularni keyingi “mustaqil test”ga qayta kiritib, yutuqni umumlashtirish mumkin emas.')
h('16. Bezarar nazoratlar: sabab va tuzatishlar')
p('Avvalgi 35 nazoratdan oltitasida asosiy statik tekshiruv qamrovi yetarli, 29 tasida cheklov bo‘lgan. Muammolar faqat model xatosi bilan bog‘liq emas edi: manifest resurslarini yechish, ko‘p initializerli APKda registr budjeti, maqsadga yetmaydigan refleksiya yo‘llari, FlowDroid XML talqini va yuklash hajmi chegarasi ham natijaga ta’sir qilgan.')
table('Qamrovni solishtirishdagi uch xil ko‘rsatkich',['O‘lchov','Yetarli qamrov','Cheklov','To‘g‘ri talqin'],[['Oldingi asosiy statik','6/35','29/35','Oldingi baseline'],['Yangi statik, faqat deep gaplar olib tashlangan proyeksiya','25/35','10/35','Eski usul bilan taqqoslash uchun hisoblangan'],['Yangi, deep tekshiruv bilan','9/35','26/35','Oxirgi benign batchining haqiqiy statik qamrovi']])
fig('coverage.png','6-rasm. 25/35 — taqqoslanadigan proyeksiya; 9/35 — deep tekshiruvli haqiqiy statik batch qamrovi. Hech biri o‘rnatishga xavfsizlik ruxsati emas.')
p('Barcha 35 APK qabul qilingan; 108,6 MiB Termux endi 128 MiB chegaraga sig‘adi. Barcha nazoratlarda 70 ballik yuqori xavf chegarasi oshmagan. F-Droid namunasi 35 ball bilan ko‘rik toifasida qolgan, qolganlari 0 ball olgan. Bu funksional xavf belgisi bilan yuqori xavfli zararli aniqlashni ajratish kerakligini ko‘rsatadi.')
p('Yetarli statik qamrov ulushi mahsulotning yakuniy assurance holatidan farq qiladi: unda runtime va instrumentatsiya ham tekshiriladi. 9/35 raqami 9 ta ilova xavfsiz deb sertifikatlangan degani emas. Deep modelda mos root topilmasligi, katta APK, native kutubxona budjeti va kutubxona xulosalarining yetishmasligi hali ham ko‘rikni talab qilishi mumkin.')
h('17. Amaliy holatlar va vaqt o‘lchovlari')
sub('17.1. Termux: katta haqiqiy bezarar APK')
p('Termux namunasi 113 880 067 bayt, SHA-256 e6265a57eb5ca363808488e3b01955958bed93bc0c8a0d281849b363b11027ec. Brauzerdagi yangi yuklash harakatidan boshlab tasdiq 3,568 soniyada, sakkiz statik bosqich 147,908 soniyada, yakuniy ish oqimi 702,608 soniyada, PDF yuklab olish 703,908 soniyada tugagan. Bu taxminan 11 daqiqa 44 soniya bo‘lib, umumiy CPU yuklamasi ostidagi bitta o‘lchovdir.')
p('Birinchi runtime ishida Android boot yakunlanganidan keyin umumiy xotira yozishga hali tayyor bo‘lmagani aniqlandi. Chegaralangan readiness tekshiruvi qo‘shilgach, faqat runtime–AI–hisobot qayta ishga tushirilgan: 499,029 soniya. Bu vaqt original yuklash va statik tahlilni o‘z ichiga olmaydi; uni to‘liq tekshiruv vaqti deb ko‘rsatish noto‘g‘ri. Qayta urinishda uch ssenariyning reset tekshiruvi muvaffaqiyatli, runtime qamrov ogohlantirishi nol va kuzatuv 243 soniya bo‘lgan.')
p('Yangilangan 15 sahifalik PDF ayni namuna xeshi va yangi runtimega bog‘langan AI izohini o‘z ichiga olgan. Ball 0 bo‘lsa ham, APK kattaligi, native kutubxonalar, strings/indikator budjeti, AV va learned/deep cheklovlari sabab umumiy qaror inconclusive bo‘lib qolgan. Tuzatilgan storage xatosi yangi assurancega qo‘shilmagan, ammo eski runtime tarixi hisobotda saqlangan.')
sub('17.2. Simplocker: dinamik fayl o‘zgarishi')
p('Haqiqiy Simplocker namunasi bilan baseline, sintetik HTTP va instrumentatsiya ssenariylarida uchta sun’iy sinov fayli yo‘qolishi va uchta .enc fayli yaratilishi qayd etilgan. Har bir bosqichning boshlang‘ich holati tekshirilgan. Kuzatuv 194 soniya, runtime boshlanishidan AI va PDFgacha 400,428 soniya, AI qismi 177,06 soniya bo‘lgan. Bu vaqt oldingi statik tahlilni o‘z ichiga olmaydi. Oila haqidagi tashqi ilmiy-texnik tavsif alohida manbada berilgan. '+c('simplocker'))
p('Ushbu holat cheklangan muhitda ransomwarega mos fayl ta’sirini ko‘rsatadi. Bitta namuna va uch ssenariy barcha ransomware oilalari aniqlanishini yoki shifrlangan fayllarni tiklash qobiliyatini isbotlamaydi. Sun’iy fayllar shaxsiy foydalanuvchi ma’lumotlari o‘rniga qo‘llangan.')
sub('17.3. Zazdi: muvaffaqiyatsiz aniqlash va keyingi tuzatish')
p('Win7Launcher 1.1 namunasi SHA-256 4593635ba742e49a64293338a383f482f0f1925871157b5c4b1222e79909e838 bilan avval 0 ball olgan. Dalil ajratishda URLlar bo‘lsa ham, AI kontekstida aloqasiz SDK metodlari ustun bo‘lgan; instrumentatsiya timeouti kuzatilgan. Keyingi umumiy chaqiruv va callback bog‘lanishlari tuzatilgach, ayni APK mustaqil statik korrelyatsiyadan 75 ball olgan. Bu rivojlantirish regressiyasi, yangi mustaqil aniqlash natijasi emas. Tashqi Zazdi tavsifi SonicWall tadqiqotiga bog‘langan. '+c('zazdi'))
p('Yakuniy qayta kuzatuvda sakkizta plaintext bufer qayd etilgan, hech biri DEX deb identifikatsiya qilinmagan. Instrumentatsiya 90 soniya davom etgan, lekin startupdan oldingi qism, UI va capture budjeti bo‘yicha cheklovlar qolgan. Statik collection-to-HTTP yo‘llarini topish real exfiltratsiya yoki jonli C2 boshqaruvini isbotlamaydi.')
sub('17.4. FakeApp va native kod holatlari')
p('FakeApp 9501 holatida FlowDroid oltita modellashtirilgan yo‘l, jumladan notification/Firebase bog‘lanishlarini ko‘rsatgan; ball 0 bo‘lib qolgan, AI esa ko‘rikni tavsiya qilgan. Haken uchun to‘rtta, MobOk uchun bitta JNI kirish dalili olingan. Bu topilmalar deep qatlamining izohga foydasini ko‘rsatadi, ammo joriy ball tizimida avtomatik zararli hukmga aylantirilmaydi.')
sub('17.5. Tezlik jadvali va o‘lchash shartlari')
table('Kuzatilgan vaqtlar',['Ish','Vaqt','Boshlanish / chegara'],[['35 benign statik batch medianasi','29.934 s / APK','Deep yoqilgan; min–max 16.7–448.0 s'],['35 benign batch wall time','1435.084 s','Batchning umumiy o‘tgan vaqti'],['110 malware statik medianasi','34.919 s / APK','Deep o‘chirilgan; min–max 12.4–135.8 s'],['110 malware batch wall time','2208.868 s','Batchning umumiy o‘tgan vaqti'],['Termux to‘liq birinchi ish oqimi','703.908 s','Brauzer yuklashdan PDFgacha; runtime storage muammosi bo‘lgan'],['Termux tuzatilgan qayta urinish','499.029 s','Faqat runtime + AI + hisobot'],['Simplocker hybrid','400.428 s','Faqat runtime + AI + hisobot']])
p('Bu raqamlar bir xil sharoitdagi tezlik poygasi emas. Batchlar, VM va CPU LLM bir-biriga yuklama bergan; bir APKning bosqichlari yoki turli APKlar parallel bajarilishi mumkin. Shu sabab wall time medianani namuna soniga ko‘paytirishga teng bo‘lishi shart emas. GPU bilan o‘lchangan nazoratli taqqoslash yo‘q; GPU o‘rnatilsa aniq necha marta tezlashishi haqida bu hujjat da’vo qilmaydi.')
h('18. Dasturiy vositalar, versiyalar va litsenziyalar')
p('Versiyalar “eng yangi” mahsulot tavsiyasi sifatida emas, mahalliy lock-fayllar va tajriba manifestlarida qayd etilgan holat sifatida beriladi. Veb xizmat muhiti va LLM training muhiti alohida. Barcha transitive Python/npm bog‘liqliklari dasturiy_bogliqliklar.csv fayliga chiqarilgan; bu lock-fayl inventari bo‘lib, huquqiy audit yoki formal SBOM sertifikati emas.')
versions={x['name']:x.get('version','') for x in lock['package']}
table('Asosiy platforma vositalari',['Vosita','Qayd etilgan versiya','Vazifa'],[[n,versions.get(n,'manifestda alohida'),role] for n,role in [('fastapi','HTTP API'),('sqlalchemy','Ma’lumotlar qatlami'),('celery','Vazifa navbati'),('androguard','APK/DEX/AXML'),('quark-engine','Xatti-harakat dalili'),('apkid','Yashirish va packer belgilari'),('frida','Dinamik kuzatuv'),('lightgbm','Semantik klassifikator'),('yara-x','Qoida tekshiruvi'),('weasyprint','PDF yaratish')]]+[['FlowDroid','2.15.1','Taint modeli'],['Ghidra','12.1.4','Native kod tahlili'],['Ollama','0.40.5 (LLM tajriba yozuvi)','Mahalliy inferensiya'],['Android','API28 / API36 x86_64','Dinamik muhit'],['Next.js / React','16.4.2 / 19.3.1','Veb interfeys'],['TypeScript / Tailwind','6.0.3 / 4.3.3','Tip tekshiruvi / dizayn'],['Python / Node.js','3.12 / 24 (Docker bazalari)','API / veb runtime'],['PostgreSQL / Redis','18 / 8 (Compose teglari)','Ma’lumotlar bazasi / navbat'],['Temurin / uv','25 / 0.13.1 (Docker)','Java vositalari / Python muhitini yig‘ish']])
p('Hujjat tayyorlash paytidagi host inventari: x86_64, Intel Core 7 240H va operatsion tizim ko‘rsatgan 16 mantiqiy CPU. ClamAV buyruq qatori 1.4.6 versiyasini qaytargan. Bu joriy inventar; o‘zgarib turadigan AV baza reviziyasi barcha eski tajribalarga orqaga tatbiq qilinmaydi. Docker Android observer yig‘ish bosqichi Node 22, veb runtime esa Node 24 bazasidan foydalanadi.')
p('Backenddagi qo‘shimcha vositalar: Uvicorn, Pydantic Settings, Alembic, psycopg, Argon2, HTTPX, python-magic, Jinja2, psutil, pyzipper, tldextract va Scapy. Frontend TanStack Query, Lucide va Zoddan foydalanadi. Sinovlar pytest, mypy, Ruff, Playwright, TypeScript va Node test runner bilan tekshirilgan. Hisobot yaratish WeasyPrintning HTML/CSS renderiga tayangan. '+c('weasy'))
table('Litsenziya va kelib chiqish bo‘yicha qaydlar',['Komponent','Mahalliy NOTICE / upstream qaydi','Tarqatishda e’tibor'],[['AegisRE kodi','MIT','LICENSE va NOTICE saqlanadi'],['Androguard / Ghidra / Qwen3','Apache-2.0','Har bir komponentning alohida notice shartlari'],['LightGBM / LAMDA kartasi','MIT','Dataset kartasi va APK huquqlari bir xil emas'],['Quark-Engine','GPL-3.0','Bog‘lash va tarqatish shakli bo‘yicha shartlar tekshiriladi'],['FlowDroid','LGPL-2.1','JAR ichidagi boshqa bog‘liqliklar ham tekshiriladi'],['Tarixiy Yara-Rules','GPL-2.0','Qoida fayllaridagi asl izoh saqlanadi'],['APKiD','GPL-3.0 / upstream tijoriy shartlari','Aynan olingan reliz shartlari tekshiriladi'],['Frida','wxWindows Library Licence 3.1 qaydi','Bridge va transitive qismlar alohida'],['Android SDK / emulator','Android upstream komponent shartlari','Tasvir va vositalarning asl litsenziyalari'],['MalEval','Dataset kartasida other','Asl foydalanish va qayta tarqatish siyosati'],['Cantarell font resursi','SIL OFL 1.1, mahalliy NOTICE','Joriy UI va hujjat shriftlari alohida tekshiriladi']])
p('Bu hujjatdagi chizma va grafiklar loyiha ma’lumotlari asosida kod orqali yaratilgan. Tashqi maqolalardan rasm ko‘chirilmagan. Hujjatning PDF shriftlari DejaVu oilasidan; shriftlar joylashtirish muhiti orqali olinadi. Litsenziya jadvali komponentlar manbasini ko‘rsatadi, butun mahsulotning tarqatilishi barcha huquqiy talablarga muvofiqligini tasdiqlamaydi.')
h('19. API, joylashtirish va operatsion nazorat')
table('Asosiy API interfeyslari',['Metod va yo‘l','Vazifa'],[['POST /api/v1/samples/upload','Xom APK baytlari, X-Filename; format/hajm tekshiruvi'],['POST /api/v1/samples/{id}/analyses','Android tahlilini yaratish'],['GET /api/v1/samples/{id}/briefing','Progress, ball, qaror, AI va hisobot holati'],['GET /api/v1/samples/{id}/evidence','Saqlangan dalillar'],['POST /api/v1/samples/{id}/sandbox/submit','Rozilik bilan izolyatsiyalangan ish'],['GET /api/v1/sandbox/tasks/{id}','Runtime ishining holati'],['POST /api/v1/samples/{id}/intelligence/refresh','Hash-only reputatsiya yangilash'],['POST /api/v1/reports','Versiyali hisobot yaratish'],['GET /api/v1/reports/{id}/download','format=pdf, html yoki json'],['GET /api/v1/system/capabilities','Haqiqiy komponent tayyorligi']])
p('Himoyalangan yo‘llar autentifikatsiyalangan sessiya va workspace doirasiga bog‘langan; mutatsiyalar X-CSRF-Token talab qiladi. Parollar Argon2id bilan saqlanadi, sessiyalar muddati va HttpOnly atributi mavjud. Hujjatda login ma’lumotlari, API kalitlari, broker tokenlari va shaxsiy sessiyalar berilmaydi. Bular qayta takrorlash uchun ochiq artefakt emas.')
p('Oxirgi validatsiyada native API/UI 8000/3000 va Compose API/UI 8001/3001 portlarida tayyorlik tekshiruvidan o‘tgan. Bu lokal kesimdagi fakt bo‘lib, tashqi domen mavjudligi yoki internetdan xavfsiz foydalanish sertifikati emas. Production joylashtirishda TLS, secure-cookie sozlamalari, tarmoq kirish chegaralari, zaxira nusxa va yangilash siyosati muhitga mos belgilanadi.')
p('Karantindagi fayllarni foydalanuvchi ish muhitida ishga tushirmaslik, runtime brokerning cheklangan API sini saqlash va natijalarni read-only dalil sifatida ko‘rish operatsion modelning bir qismidir. LLM ishiga katta model yuklash static workerning resursini siqishi mumkin; navbat, vaqt va xotira budjetlari shu sabab alohida kuzatiladi.')
h('20. Qayta takrorlash va dalil yaxlitligi')
p('Loyihada har bir tajriba uchun kod va kirish ma’lumotlari xeshi, sozlama, vaqt, yorliq va qamrov yozuvlari saqlanadi. Hujjatdagi raqamlarni qayta hisoblash uchun APKni qayta bajarish shart emas: ilovadagi JSON va CSV yetarli. Asl tahlilni qayta bajarish uchun esa ayni xeshli APKlar, vositalar, qoida bazalari va mos muhit kerak; bularning barchasi hujjat ZIPiga qo‘shilmagan.')
sub('20.1. Hujjatni qayta yaratish')
code('python docs/academic-uz/build_document.py\n# Chiqish: docs/academic-uz/AegisRE_Akademik_Hujjat_UZ_2026-10-23.*')
p('Generator mahalliy docs, rules va training dalillaridan o‘qiydi. PDF uchun WeasyPrint, Word uchun python-docx, grafiklar uchun Matplotlib va HTMLni tahlil qilish uchun BeautifulSoup ishlatiladi. Generator detektorni qayta o‘qitmaydi, APKni bajarmaydi va production sozlamasini o‘zgartirmaydi. Qayta yaratishda mahalliy dalil fayllari yangilansa, yangi hujjat kesimi va xeshlari ham yangilanadi.')
sub('20.2. LightGBM tajribasini qayta bajarish')
code('.venv/bin/python -m scripts.fetch_android_training_data\n.venv/bin/python -m scripts.train_android_model \\\n  --dataset var/ml-research \\\n  --output var/tools/android-model-reproduction \\\n  --split-policy temporal --feature-profile semantic')
p('Bu buyruq nomzod natijasini yaratadi; production vaznlarini avtomatik almashtirish tavsiya etilmaydi. Muhim qayta takrorlash cheklovi: trainer chiqariladigan APK xeshlarini joriy holdout manifestlari va karantindan ham yig‘adi. Shuning uchun keyinroq o‘zgargan karantin bilan ishga tushirish dastlabki 29 xeshli ro‘yxatni aynan takrorlamasligi mumkin. Aniq replikatsiya uchun ilovadagi temporal evaluation excluded_apk_hashes va kirish reviziyasi bir xil bo‘lishi kerak.')
sub('20.3. LLM tajribasini qayta bajarish')
code('.venv-train/bin/python -m scripts.fetch_android_llm_base\n.venv-train/bin/python -m scripts.train_android_llm \\\n  --dataset training/android_reverse/pilot.jsonl \\\n  --output var/llm-training/reproduction-v1 \\\n  --epochs 3 --layers 2 --rank 8 --lr 0.00008 \\\n  --threads 6 --max-length 2304 --seed 20261020')
p('Alohida training muhitida qayd etilgan Torch/Transformers/PEFT versiyalari o‘rnatilgan bo‘lishi kerak. Har safar yangi chiqish katalogi tanlanadi. JSONL bilan o‘qitishni takrorlash va asl APKdan ayni kontekstni qayta ajratish ikki xil ishdir; ikkinchisi eski lokal validation dalillarini ham talab qiladi. Bazaviy vaznlar, katta Parquet fayllari va malware APKlar hujjat paketiga joylashtirilmagan, ularning manba havolalari va xeshlari berilgan.')
sub('20.4. Oxirgi tekshirish dalili')
table('2026-10-23 release validatsiyasi',['Tekshiruv','Saqlangan natija'],[['Backend testlari','289 o‘tgan'],['Frontend testlari','6 o‘tgan'],['Python lint / typing','O‘tgan'],['Frontend lint / types / production build','O‘tgan'],['Benchmark davomida statik kod xeshlari','O‘zgarmagan'],['Post-benchmark o‘zgarish','Runtime shared-storage readiness tuzatishi'],['Deploy tekshiruvi','Backend va guest kod xeshlari mos'],['Termux PDF','15 sahifa, xesh va yangi runtime/AI bog‘lanishi tekshirilgan']])
p('Unit testlar parser, avtorizatsiya, qamrov, schema, ball va regressiya qoidalarini tekshiradi. Testlarning o‘tishi malware aniqlash recalliga teng emas. Ushbu hujjat tayyorlashda 289+6 test qaytadan ishga tushirilmagan; oxirgi release yozuvi manba sifatida keltirilgan. Hujjatning o‘zi uchun esa fayl soni, ma’lumot yaxlitligi, metrikalar va PDF/Word tuzilmasi alohida tekshiriladi.')
h('21. Ishonchlilikka tahdidlar va ochiq muammolar')
table('Natijani umumlashtirish cheklovlari',['Muammo','Natijaga ta’sir','Keyingi tekshiruv'],[['Korpus qayta ishlatilgan','Sozlash va baholash orasida og‘ish','Tegilmagan, oldindan muzlatilgan yangi test'],['Tarixiy malware ustun','Joriy tahdid tarqalishi ifodalanmagan','Vaqt va oilaga ajratilgan yangi korpus'],['Bezarar nazorat atigi 35','FPR oralig‘i keng; funksional xilma-xillik kam','Ko‘p funksiyali real ilovalar va ekspert tekshiruvi'],['LAMDA belgi lug‘ati barcha yillardan','Temporal sizib o‘tish xavfi','Lug‘atni faqat train yillarida tuzish'],['AVga tayangan yorliqlar','Mustaqil xulqiy ground truth yo‘q','Ko‘p manba va ekspert adjudikatsiyasi'],['X86_64, tarmoqsiz runtime','ARM, live-C2 va uzoq delay qamrovi yo‘q','Alohida xavfsiz, nazoratli test dizayni'],['LLM parchali kontekst','Muhim yo‘l yo‘qolishi yoki asossiz bog‘lanish','Dalil retrievalini va semantik validatorni baholash'],['CPU umumiy yuklamasi','Vaqtlar beqaror','Yakka va parallel p50/p95 tajribalari'],['Deep timeout / root yo‘qligi','Ko‘p abstention','Manba/sink modeli va budjetni asosli yaxshilash']])
p('Hech bir qatlamning salbiy natijasi barcha zararli yo‘llar yo‘qligini isbotlamaydi. Shifrlangan payload uchun kalit yoki server javobi bo‘lmasa, asl kod ochilmasligi mumkin. Kechiktirilgan, geografiyaga bog‘liq, autentifikatsiya talab qiladigan yoki maxsus qurilmada uyg‘onadigan xatti-harakatni qisqa izolyatsiyalangan ishga tushirish bilan to‘liq ko‘rish mumkin emas. Bu cheklovlar yo‘q deb yozish tahlilni kuchaytirmaydi; ularni dalil bilan ajratish qarorni ishonchliroq qiladi.')
p('Noto‘g‘ri musbatlarni kamaytirish uchun namuna yoki paketga allowlist qo‘shish oson, ammo bunday yo‘l zararli kodni qonuniy nom ostida yashirishga ochiq bo‘ladi. Loyihadagi tuzatishlar umumiy parser va graf mantiqiga qaratilgan. Shu bilan birga mavjud benchmarkga qayta-qayta qarashning o‘zi ham metodologik moslashish xavfini tug‘diradi; yangi mustaqil korpus zarur.')
h('22. Keyingi tadqiqotlar rejasi')
p('Quyidagi ishlar bajarilgan natija emas, keyingi bosqich takliflaridir. Birinchi ustuvorlik — yangi, mustaqil belgilangan, vaqt va oila bo‘yicha ajratilgan korpus. Model va threshold test ochilishidan oldin muzlatiladi; barcha vaqt tugashi, parser xatosi va abstention denominatorlarda saqlanadi. Zararli recall, FPR, qamrov va p95 vaqt birgalikda e’lon qilinadi.')
p('Ikkinchi yo‘nalish — evidence retrieval sifatini baholash: LLMga qaysi metod yoki runtime voqeasi yetmaganini o‘lchash, so‘ng haqiqiy argument darajasidagi oqim dalili bilan matnli gipotezani ajratish. Kichik Codex targetlarini ko‘paytirishning o‘zi ekspert ground truth o‘rnini bosa olmaydi. Yangi fine-tuning faqat teng sharoitdagi bazaviy modeldan ustunligi ko‘rsatilgach ko‘rib chiqiladi.')
p('Uchinchi yo‘nalish — tezlikni nazoratli optimallashtirish: o‘zgarmagan dalilni xesh asosida keshlash, AI va statik ishlar uchun alohida navbat, keraksiz qayta AI generatsiyasini kamaytirish, GPU va CPUni bir xil prompt/datasetda solishtirish. Oldin muvaffaqiyatsiz bo‘lgan emulator snapshot yo‘li faqat barqaror reset tekshiruvidan keyin qayta baholanadi.')
p('To‘rtinchi yo‘nalish — ishonchlilikni kalibrlash. Saralash ballini haqiqiy ehtimolga aylantirish uchun alohida kalibrlash to‘plami, real tarqalishga yaqin sinf nisbati va reliability diagram kerak. Bunday ish bajarilmaguncha interfeysdagi 0–100 soni xavf ehtimoli foizi deb ko‘rsatilmasligi lozim.')
h('23. Xulosa')
p('AegisRE Android APK uchun ko‘p qatlamli dalil yig‘ish va tahlil platformasi sifatida ishlaydi. Statik tahlil, chegaralangan dinamik kuzatuv, signatura va semantik model, avtomatik LLM izohi hamda versiyali hisobot bir ish oqimiga birlashtirilgan. So‘nggi regressiya avvalgi musbat natijalarni saqlagan va bezarar nazoratlarda ayrim qamrov muammolarini kamaytirgan.')
p('Dalillar 110 ta ilgari ishlatilgan zararli APKda 92 ta birlashtirilgan va 87 ta signatura hissalarisiz aniqlashni ko‘rsatadi. Bezarar 35 nazoratda yuqori xavfli ogohlantirish yo‘q, ammo deep bilan 26 ta qamrov cheklovi mavjud. Alohida temporal learned-model natijasi va rad etilgan LoRA pilot tajribasi tizimga ehtiyotkor ilmiy baho berishni talab qiladi. Hozirgi ma’lumotlar 90–98% umumiy ishonchlilik yoki chetlab o‘tib bo‘lmaslikni tasdiqlamaydi.')
p('Loyihaning amaliy qiymati tekshiriladigan dalillarni birlashtirish, yo‘q qamrovni yashirmaslik va mutaxassis ko‘rigini tezlashtirishdadir. Keyingi ilmiy yutuq tanish benchmarkni 100%ga chiqarish bilan emas, yangi mustaqil korpusda xatolar, qamrov va vaqtni birgalikda kamaytirish bilan o‘lchanadi.')
h('A ilova. Ma’lumotlar va model manbalari reyestri')
p('Havolalar asl manbalarga olib boradi. Mahalliy fayl nomi ommaviy URL bilan almashtirib to‘qilmagan. Asosiy dataset reviziyalari quyida, har bir yuklama xeshi esa elektron ilovalarda saqlangan. Zararli APK baytlari hujjat paketiga kiritilmagan.')
table('Asosiy ma’lumotlar reyestri',['Resurs','Reviziya / hajm','Vazifa'],[['LAMDA',inputs['revision'],'25 fayl; ML train/validation/test'],['MalEval','a5bd8d81116d2936a3edcd7eae5b26403aabdbd4','APK regressiya korpusi'],['MalEval kodi','c906fa1e83d89c5f2473f9ef4f93320382cae3df','Kelib chiqish metama’lumoti'],['Tarixiy Android malware repo','3097faef00fb38afaf4bb90e25167907047ec607','Ilgari olingan APK / LLM dalillari'],['LLM pilot JSONL','38 yozuv; 22/4/12','Mahalliy yozilgan targetlar'],['LLM full-context','2 yozuv, ayni test APKlari','Kontekst hajmi tekshiruvi'],['Qwen3-4B','1cfa9a7208912126459214e8b04321603b3df60c','Bazaviy vaznlar'],['API-ruxsat mapping',M['mapping_source_sha256'],'LAMDA/PScout kelib chiqishi']])
for f in training_files:
    p('<b>'+esc(f['path'])+'</b> — loyiha guruhi: '+esc(f['project_split'])+'. <a href="'+esc(f['url'])+'">Aniq reviziyadagi faylni ochish</a>. SHA-256: <span class="hash">'+f['sha256']+'</span>.')
h('B ilova. LLM pilot misollari va aniq artefaktlar')
table('LLM real va sintetik misollarining taqsimoti',['Split','Kelib chiqish guruhi','Misollar'],[[a,b,n] for (a,b),n in sorted(collections.Counter((s['split'],s['lineage']) for s in pilot).items())])
p('Pilot JSONL va full_context_eval.jsonlning ayni nusxalari ilovalar/llm_dataset katalogida berilgan; ular dalil parchalari va target matnlaridir, bajariluvchi APKlar emas. Misol darajasidagi ID, manba turi, APK xeshi, kontekst xeshi va mavjud manba havolalari llm_38_misol_provenance.csv faylida joylashgan. Agar asl JSONL faqat lokal report manbasini ko‘rsatgan bo‘lsa, bu chegaralangan provenance sifatida saqlanadi.')
table('LLM artefakt xeshlari',['Artefakt','SHA-256'],[['pilot.jsonl',L['dataset']['sha256']],['full_context_eval.jsonl',L['dataset']['full_context_evaluation']['sha256']],['LoRA adapter',L['export']['adapter_sha256']]]+[[x['name'],x['gguf_sha256']] for x in L['export']['models']])
h('C ilova. Vositalarning mahkamlangan yuklamalari')
p('SDK manifestida upstream SHA-1 berilgan; u SHA-256 deb qayta nomlanmagan. Boshqa quyidagi artefaktlar SHA-256 bilan qayd etilgan. To‘liq URLlar vosita_yuklamalari_pinned.jsonda ham mavjud.')
for item in artifacts:
    d=item['data'];p('<b>'+esc(item['manifest'])+'</b>')
    if item['manifest'].endswith('android-sdk/provenance.json'):
        for v in d:p(esc(v['name'])+' — <a href="'+esc(v['url'])+'">yuklama</a>; SHA-1: '+v['sha1']+'; '+str(v['size'])+' bayt.')
    elif isinstance(d,dict) and 'url' in d:p('<a href="'+esc(d['url'])+'">'+esc(d.get('filename','Yuklama'))+'</a>; SHA-256: '+d['sha256'])
    elif 'instrumentation' in item['manifest']:p('Frida '+d['version']+' — <a href="'+esc(d['source'])+'">server arxivi</a>; arxiv SHA-256: '+d['sha256_archive']+'; binary SHA-256: '+d['sha256_binary'])
    elif 'quark-rules' in item['manifest']:p('Commit '+d['commit']+'; arxiv SHA-256 '+d['archive_sha256']+'; '+str(d['rules'])+' qoida. '+c('quarkrules'))
    else:p('Tarixiy Android YARA fayllarining manbasi va har bir xeshi elektron manifestda berilgan. '+c('yararules'))
h('D ilova. Dalil–da’vo mosligi va elektron paket')
table('Asosiy da’volarning lokal dalillari',['Da’vo','Mahalliy manba'],[['92/110, 87/110; 35 benign','docs/android-benign-evaluation.json'],['289+6 test; deploy; Termux','docs/android-benign-release-validation.json'],['Statik va runtime kod kesimi','docs/android-benign-release-freeze.json'],['621 belgi, threshold, vazn xeshi','rules/android-model/manifest.json'],['LAMDA qatorlari va temporal natija','docs/android-model-temporal-evaluation.json'],['25 training fayl xeshi','docs/android-model-training-inputs.json'],['LoRA parametrlari va rad etilgan promotion','docs/android-llm-finetuning-evaluation.json'],['Hybrid / Simplocker kuzatuvi','docs/android-hybrid-validation.json'],['Zazdi tuzatish va oraliq muvaffaqiyatsizliklar','docs/android-detection-fix-validation.json'],['Ball formulasi','services/analysis/extract.py'],['Qaror va noaniqlik','services/analysis/assurance.py'],['AI dalil siyosati','services/ai/reverse.py']])
table('Elektron ilovalar',['Fayl','Mazmun'],[['apk_145_natija_va_manbalar.csv','145 APK: to‘liq xesh, ball, vaqt, manba va qamrov'],['apk_manba_boglanishlari.json','APK xeshi → asl manifestlar va mavjud URLlar'],['lamda_25_fayl_havola_sha256.csv','Aniq training/validation/test yuklama manzillari'],['model_621_belgi.csv','Model kirish belgilarining to‘liq tartibi'],['qwen3_bazaviy_vaznlar.csv','3 ta bazaviy checkpoint shard havolasi, hajmi va SHA-256'],['llm_38_misol_provenance.csv','LLM misollarining split va kelib chiqishi'],['llm_dataset/','Aynan foydalanilgan kichik JSONL to‘plamlari'],['dasturiy_bogliqliklar.csv','Python/npm lock va training versiyalari'],['vosita_yuklamalari_pinned.json','SDK, Frida, FlowDroid, Ghidra, qoidalar'],['mahalliy_dalillar_sha256.csv','Tayanch loyiha fayllarining hujjat kesimidagi xeshlari'],['bibliografiya.csv / bibliografiya.bib','Manbalar va iqtibos metama’lumotlari'],['havolalar_tekshiruvi.json','Bibliografik URLlarning HTTP tekshiruvi; ochilmaganlari ham qayd etiladi'],['dalillar/','Asl eksperiment JSON nusxalari'],['paket_sha256.json','Tayyor paket fayllarining nazorat xeshlari']])
p('CSVlar UTF-8 BOM bilan saqlanadi. JSONdagi original inglizcha kalit va diagnostikalar ilmiy dalilning aynanligini saqlash uchun tarjima qilinmagan; asosiy akademik bayon o‘zbek tilida. Ushbu hujjat repozitoriydagi avvalgi kesimlarning barcha tavsiflarini joriy holatga tenglashtirmaydi. Nomzod, tajriba, rad etilgan va amaldagi qismlar alohida belgilangan.')
h('E ilova. Atamalar lug‘ati')
table('Asosiy atamalar',['Atama','Ushbu hujjatdagi ma’nosi'],[['APK','Android ilovasining paket fayli'],['DEX / Dalvik','Android baytkod formati / tegishli instruksiyalar'],['C2','Buyruq va boshqaruv infratuzilmasi; oddiy URL bilan teng emas'],['Statik tahlil','Ilovani ishga tushirmasdan tuzilma va kodni tekshirish'],['Dinamik tahlil','Cheklangan muhitda ishga tushirib kuzatish'],['Taint / ma’lumot oqimi','Manbadan qabul qiluvchiga modeldagi ma’lumot bog‘lanishi'],['JNI / native','Java va mahalliy mashina kodi orasidagi chegara'],['Obfuskatsiya','Kod yoki ma’noni tushunishni qiyinlashtirish'],['Recall','Zararli yorliqli namunalar ichida aniqlangan ulush'],['FPR','Bezarar yorliqli namunalar ichida noto‘g‘ri musbat ulush'],['Abstention','Dalil yetarli emasligi sabab qat’iy salbiy xulosa bermaslik'],['Coverage / qamrov','Rejalangan tekshiruvning bajarilgan qismi va cheklovlari'],['Holdout','Sozlashda ishlatilmagan ajratilgan baholash guruhi'],['Regression','Oldin ko‘rilgan namunalarda buzilish yo‘qligini tekshirish'],['Concept drift','Vaqt bilan belgi va yorliq munosabatining o‘zgarishi'],['LoRA','Bazaviy vaznga past rangli o‘qitiladigan qo‘shimcha'],['NLL / loss','Maqsad tokenlarini model bashoratlash yo‘qotishi'],['Provenance','Dalilning manbasi, versiyasi va kelib chiqish zanjiri'],['SHA-256','Fayl baytlarini identifikatsiya qiluvchi kriptografik xesh'],['Cold boot','Oldingi runtime holatini davom ettirmasdan yangi yuklash']])
h('Foydalanilgan adabiyotlar va rasmiy manbalar')
p('Quyidagi manbalar metodologiya yoki aniq komponentga bog‘langan. Murojaat sanasi: 2026-10-23. Ilova CSVlaridagi per-fayl va per-APK havolalari ushbu asosiy bibliografiyani to‘ldiradi. Havolaning ochilishi undagi barcha faktlar yoki APK yorlig‘i mustaqil tasdiqlanganini anglatmaydi.')
for r in refs:p(f'<b>[{r["number"]}] '+(esc(r['author'])+'.</b> '+esc(r['title']) if r['author'] else esc(r['title'])+'</b>')+(' ('+r['year']+').' if r['year'] else '.')+' '+esc(r['kind'])+'. <a href="'+esc(r['url'])+'">'+esc(r['url'])+'</a>')
# JSONL — foydalanuvchining lokal tajribasidagi ayni dalil to‘plami.
(A/'llm_dataset').mkdir(exist_ok=True)
for name in ['pilot.jsonl','full_context_eval.jsonl','manifest.json','requirements.txt']:
    shutil.copy2(ROOT/'training/android_reverse'/name,A/'llm_dataset'/name)
(A/'lockfiles').mkdir(exist_ok=True)
for name,source in [('uv.lock','uv.lock'),('web-package.json','apps/web/package.json'),('web-package-lock.json','apps/web/package-lock.json'),('pyproject.toml','pyproject.toml'),('LICENSE','LICENSE'),('NOTICE.txt','NOTICE.md')]:
    shutil.copy2(ROOT/source,A/'lockfiles'/name)
# Grafiklar: to‘g‘ridan-to‘g‘ri loyiha raqamlaridan, tashqi rasm ishlatilmagan.
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
plt.rcParams.update({'font.family':'DejaVu Sans','font.size':11,'axes.spines.top':False,'axes.spines.right':False,'axes.titleweight':'bold','savefig.facecolor':'white'})
BLUE='#2563eb'; NAVY='#16345b'; SLATE='#64748b'; PALE='#e2e8f0'; TEAL='#0d9488'; AMBER='#c67c13'
def savechart(name,fig):
    fig.savefig(AS/name,dpi=220,bbox_inches='tight');plt.close(fig)
def box(ax,x,y,w,hh,title,body,color=BLUE):
    ax.add_patch(FancyBboxPatch((x,y),w,hh,boxstyle='round,pad=0.018,rounding_size=0.025',facecolor='#f1f5f9',edgecolor=color,linewidth=1.6))
    ax.text(x+w/2,y+hh*.68,title,ha='center',va='center',fontsize=12,fontweight='bold',color=NAVY)
    ax.text(x+w/2,y+hh*.30,body,ha='center',va='center',fontsize=9.5,color=SLATE)
def arrow(ax,a,b):ax.add_patch(FancyArrowPatch(a,b,arrowstyle='-|>',mutation_scale=13,lw=1.4,color=SLATE))
f,ax=plt.subplots(figsize=(9,5.6));ax.set(xlim=(0,1),ylim=(0,1));ax.axis('off')
box(ax,.03,.77,.25,.16,'Veb / API','Yuklash • sessiya • progress')
box(ax,.38,.77,.25,.16,'Karantin / DB','SHA-256 • dalil • versiya')
box(ax,.73,.77,.23,.16,'Celery navbatlari','Statik • runtime • AI')
arrow(ax,(.28,.85),(.37,.85));arrow(ax,(.63,.85),(.72,.85))
box(ax,.03,.43,.27,.20,'Statik qatlam','DEX / manifest / graf\nAV / YARA / LightGBM')
box(ax,.37,.43,.27,.20,'Android VM','Broker → Docker / KVM\nTashqi tarmoq yopiq',TEAL)
box(ax,.71,.43,.26,.20,'Chuqur tekshiruv','FlowDroid / Ghidra\nTanlab, vaqt chegarasi')
for x in [.16,.50,.84]:arrow(ax,(.84,.75),(x,.65))
box(ax,.12,.07,.32,.19,'Ball va assurance','Deterministik qaror\nQamrov cheklovi saqlanadi')
box(ax,.57,.07,.32,.19,'LLM → hisobot','Dalilli gipoteza / qisqa izoh\nPDF • HTML • JSON')
for x in [.16,.5,.84]:arrow(ax,(x,.41),(.28,.28))
arrow(ax,(.44,.16),(.55,.16));savechart('architecture.png',f)
f,ax=plt.subplots(figsize=(9,3.3));ax.set(xlim=(0,1),ylim=(0,1));ax.axis('off')
for x,t,b in [(.02,'1. Baseline','Yangi boot\nTest fayllari → kuzatuv'),(.36,'2. HTTP ssenariysi','Yangi boot • shartli\nLokal {} javobi'),(.70,'3. Frida kuzatuvi','Yangi boot\nAPI / buffer / delay')]:box(ax,x,.28,.27,.46,t,b)
arrow(ax,(.30,.51),(.34,.51));arrow(ax,(.64,.51),(.68,.51))
ax.text(.5,.10,'Har safar: boshlang‘ich holat → xesh tekshiruvi → natija → tozalash',ha='center',color=NAVY,fontsize=11);savechart('dynamic.png',f)
f,ax=plt.subplots(figsize=(9,3.2));ax.set(xlim=(0,1),ylim=(0,1));ax.axis('off')
for x,t,b in [(.02,'2013–2023','TRAIN\n915 288 qator\n517 089 noyob vektor'),(.36,'2024','VALIDATSIYA\n48 427 yozuv\nThreshold tanlash'),(.70,'2025','TEST\n44 663 yozuv\n23 zararli yozuv')]:box(ax,x,.27,.27,.53,t,b)
arrow(ax,(.30,.52),(.34,.52));arrow(ax,(.64,.52),(.68,.52));ax.text(.5,.08,'2015 yo‘q. Upstream belgi lug‘ati barcha yillarni ko‘rgan.',ha='center',color=AMBER,fontsize=11);savechart('training.png',f)
f,axs=plt.subplots(1,2,figsize=(9,3.8));x=[0,1];w=.32
axs[0].bar([i-w/2 for i in x],[2.9435,2.4771],width=w,color=SLATE,label='Bazaviy')
axs[0].bar([i+w/2 for i in x],[1.4482,1.1363],width=w,color=BLUE,label='LoRA');axs[0].set_xticks(x,['Validatsiya','Test']);axs[0].set_ylabel('Mean-example NLL');axs[0].set_title('Maqsad matni loss’i');axs[0].legend(frameon=False,fontsize=9)
axs[1].bar([0,1,2,3],[10,10,1,0],color=[SLATE,BLUE,SLATE,BLUE]);axs[1].set_xticks([0,1,2,3],['Base\nparcha','LoRA\nparcha','Base\nfull*','LoRA\nfull*']);axs[1].set_ylim(0,13);axs[1].set_ylabel('Mos kategoriya soni');axs[1].set_title('Generatsiya natijasi')
for i,(v,label) in enumerate(zip([10,10,1,0],['10/12','10/12','1/2','0/2'])):axs[1].text(i,v+.35,label,ha='center')
f.text(.74,-.02,'* Moslashtirilgan serving shabloni',ha='center',fontsize=9,color=SLATE);f.tight_layout();savechart('lora.png',f)
f,ax=plt.subplots(figsize=(9,3.1));labels=['Birlashtirilgan','AV/YARA/katalog hissalarisiz'];det=[92,87]
ax.barh(labels,det,color=BLUE,label='Aniqlangan');ax.barh(labels,[110-v for v in det],left=det,color=PALE,label='Thresholdga yetmagan');ax.set_xlim(0,110);ax.set_xlabel('APK soni (jami 110)');ax.invert_yaxis()
for i,v in enumerate(det):ax.text(v/2,i,f'{v}/110 • {v/110*100:.1f}%',ha='center',va='center',color='white',fontweight='bold');ax.text(v+(110-v)/2,i,str(110-v),ha='center',va='center',color=NAVY)
ax.legend(loc='upper center',bbox_to_anchor=(.5,-.26),ncols=2,frameon=False);savechart('regression.png',f)
f,ax=plt.subplots(figsize=(9,3.4));lab=['Oldingi asosiy statik','Yangi asosiy statik proyeksiya','Yangi deep bilan'];val=[6,25,9]
ax.barh(lab,val,color=TEAL,label='Statik qamrov yetarli');ax.barh(lab,[35-v for v in val],left=val,color=PALE,label='Cheklov qolgan');ax.set_xlim(0,35);ax.set_xlabel('Bezarar nazoratlar soni (jami 35)');ax.invert_yaxis()
for i,v in enumerate(val):ax.text(v/2,i,str(v),ha='center',va='center',color='white',fontweight='bold');ax.text(v+(35-v)/2,i,str(35-v),ha='center',va='center',color=NAVY)
ax.legend(loc='upper center',bbox_to_anchor=(.5,-.22),ncols=2,frameon=False);savechart('coverage.png',f)
# HTML / PDF.
NAME='AegisRE_Akademik_Hujjat_UZ_2026-10-23'
css='''
@page { size:A4; margin:19mm 18mm 20mm; @top-left{content:"AegisRE • Android tahlili";font:8pt "DejaVu Sans";color:#64748b} @top-right{content:"Akademik hujjat | 23.10.2026";font:8pt "DejaVu Sans";color:#64748b} @bottom-left{content:"Dalil • metodologiya • natija";font:8pt "DejaVu Sans";color:#64748b} @bottom-right{content:counter(page) " / " counter(pages);font:8pt "DejaVu Sans";color:#64748b} }
@page:first{margin:0;@top-left{content:none}@top-right{content:none}@bottom-left{content:none}@bottom-right{content:none}}
*{box-sizing:border-box}body{font-family:"DejaVu Sans",sans-serif;font-size:10pt;line-height:1.5;color:#243247;margin:0}p{margin:0 0 10pt;orphans:3;widows:3;text-align:justify;overflow-wrap:anywhere}a{color:#1d4ed8;text-decoration:none;overflow-wrap:anywhere}h2{font-size:21pt;line-height:1.2;color:#17375e;margin:0 0 18pt;break-before:page;break-after:avoid;font-weight:700}h3{font-size:12pt;color:#1d4ed8;margin:18pt 0 9pt;break-after:avoid}table{border-collapse:collapse;width:100%;table-layout:fixed;font-size:8.1pt;line-height:1.4;margin:8pt 0 14pt}th{background:#17375e;color:#fff;text-align:left;font-weight:600}td,th{padding:7pt 6pt;vertical-align:top;border-bottom:1px solid #dbe3ed;overflow-wrap:anywhere}tr{break-inside:avoid}tr:nth-child(even)td{background:#f1f5f9}thead{display:table-header-group}.caption{font-size:9pt;color:#475569;line-height:1.4;margin:6pt 0 12pt;text-align:left;break-after:avoid}.table-title{font-weight:700;color:#17375e;font-size:9.3pt;break-after:avoid;margin-top:15pt}.note{background:#eff6ff;border-left:4px solid #2563eb;padding:12pt 14pt;margin:14pt 0;break-inside:avoid}.note p{margin:0}.cite{font-weight:600;white-space:nowrap}figure{margin:15pt 0;break-inside:avoid}figure img{width:100%}figcaption{font-size:8.5pt;line-height:1.4;color:#475569;margin-top:8pt}pre{font-family:"DejaVu Sans Mono";font-size:8pt;line-height:1.5;background:#f1f5f9;border:1px solid #dbe3ed;padding:10pt;white-space:pre-wrap;overflow-wrap:anywhere;break-inside:avoid}.cover{height:297mm;padding:34mm 24mm 24mm;background:linear-gradient(140deg,#eaf1ff 0%,#ffffff 58%,#edf7f8 100%);break-after:page;color:#16345b}.eyebrow{font-size:11pt;letter-spacing:2px;font-weight:700;color:#2563eb}.cover h1{font-size:48pt;line-height:1.05;margin:35mm 0 10mm}.cover .subtitle{font-size:23pt;line-height:1.35;font-weight:600;text-align:left;max-width:165mm}.cover .rule{height:2mm;width:26mm;background:#2563eb;margin:14mm 0}.cover .desc{font-size:12pt;line-height:1.6;max-width:156mm;text-align:left}.cover .meta{margin-top:28mm;font-size:10pt;color:#64748b}.toc a{display:block;border-bottom:1px solid #e2e8f0;padding:3pt 0;font-size:8.6pt;color:#17375e}.toc a::after{content:target-counter(attr(href),page);float:right;font-weight:bold}.toc h2{margin-bottom:14pt}.dataentry{font-size:9pt;line-height:1.35;margin-bottom:7pt}.hash{font-family:"DejaVu Sans Mono";font-size:8pt}@media screen{body{max-width:900px;margin:auto;padding:24px}.cover{height:auto;min-height:800px}h2{margin-top:60px}}
'''
cover='<div class="cover"><div class="eyebrow">ILMIY–TEXNIK HUJJAT • O‘ZBEK TILIDA</div><h1>AegisRE</h1><p class="subtitle">Sun’iy intellekt yordamida Android APK tahlili va teskari muhandislik</p><div class="rule"></div><p class="desc">Arxitektura, algoritmlar, o‘qitish ma’lumotlari, eksperimentlar, natijalar va qayta takrorlash uchun manbalar.</p><div class="meta">Dalillar kesimi: 23-oktabr 2026-yil<br>Versiya 1.0 • Mahalliy loyiha dalillariga asoslangan<br>Akademik texnik hisobot; mustaqil sertifikatlash emas</div></div>'
headers=[text for kind,text in blocks if kind=='h2']
toc='<div class="toc"><h2>Mundarija</h2>'+''.join(f'<a href="#s{i}">{esc(t)}</a>' for i,t in enumerate(headers))+'</div>'
body=[];hi=0;ti=0
for kind,v in blocks:
    if kind=='h2':body.append(f'<h2 id="s{hi}">{esc(v)}</h2>');hi+=1
    elif kind=='h3':body.append('<h3>'+esc(v)+'</h3>')
    elif kind=='p':body.append(('<p class="dataentry">' if v.startswith('<b>Baseline/') else '<p>')+v+'</p>')
    elif kind=='note':body.append('<div class="note"><p>'+v+'</p></div>')
    elif kind=='code':body.append('<pre>'+esc(v)+'</pre>')
    elif kind=='figure':body.append(f'<figure><img src="assets/{v[0]}" alt="{esc(v[1])}"><figcaption>{esc(v[1])}</figcaption></figure>')
    elif kind=='table':
        ti+=1;title,heads,rr=v
        body.append(f'<div class="table-title">{ti}-jadval. {esc(title)}</div><table><thead><tr>'+''.join('<th>'+esc(t)+'</th>' for t in heads)+'</tr></thead><tbody>'+''.join('<tr>'+''.join('<td>'+esc(x)+'</td>' for x in row)+'</tr>' for row in rr)+'</tbody></table>')
markup='<!DOCTYPE html><html lang="uz"><head><meta charset="utf-8"><title>AegisRE — akademik hujjat</title><meta name="author" content="AegisRE loyiha hujjatlari"><style>'+css+'</style></head><body>'+cover+toc+''.join(body)+'</body></html>'
# Juda uzun xesh va matn bo‘laklarini PDFda sahifadan chiqarib yubormaslik.
from bs4 import BeautifulSoup, NavigableString
soup=BeautifulSoup(markup,'html.parser')
for node in list(soup.find_all(string=True)):
    if node.parent.name in ['script','style']:continue
    t=str(node)
    t=re.sub(r'\b[a-f0-9]{40,64}\b',lambda m:'\u200b'.join(m.group()[i:i+8] for i in range(0,len(m.group()),8)),t)
    if t!=str(node):node.replace_with(t)
html_path=OUT/(NAME+'.html');html_path.write_text(str(soup))
from weasyprint import HTML
HTML(filename=str(html_path)).write_pdf(OUT/(NAME+'.pdf'))
# Word: tahrirlanadigan matn, jadval va haqiqiy giperhavolalar.
from docx import Document
from docx.shared import Inches,Pt,RGBColor,Cm
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.opc.constants import RELATIONSHIP_TYPE as RT
doc=Document();sec=doc.sections[0];sec.page_height=Cm(29.7);sec.page_width=Cm(21);sec.top_margin=Cm(2);sec.bottom_margin=Cm(2);sec.left_margin=Cm(1.8);sec.right_margin=Cm(1.8)
normal=doc.styles['Normal'];normal.font.name='DejaVu Sans';normal.font.size=Pt(10);normal.paragraph_format.line_spacing=1.25;normal.paragraph_format.space_after=Pt(8)
for n in ['Heading 1','Heading 2','Heading 3']:doc.styles[n].font.name='DejaVu Sans';doc.styles[n].font.color.rgb=RGBColor.from_string('17375E')
doc.styles['Heading 1'].font.size=Pt(20);doc.styles['Heading 2'].font.size=Pt(12)
header=sec.header.paragraphs[0];header.text='AegisRE  •  Android tahlili                           Akademik hujjat | 23.10.2026';header.style=doc.styles['Caption']
footer=sec.footer.paragraphs[0];footer.alignment=WD_ALIGN_PARAGRAPH.RIGHT
field=OxmlElement('w:fldSimple');field.set(qn('w:instr'),'PAGE');footer._p.append(field)
doc.core_properties.title='AegisRE — Android APK tahlili: akademik hujjat';doc.core_properties.subject='Arxitektura, manbalar, o‘qitish va baholash';doc.core_properties.author='AegisRE loyiha hujjatlari';doc.core_properties.language='uz-Latn'
doc.add_paragraph('ILMIY–TEXNIK HUJJAT',style='Subtitle');doc.add_heading('AegisRE',0);doc.add_heading('Sun’iy intellekt yordamida Android APK tahlili va teskari muhandislik',1)
doc.add_paragraph('Arxitektura, algoritmlar, o‘qitish ma’lumotlari, eksperimentlar, natijalar va manbalar.');doc.add_paragraph('Dalillar kesimi: 23-oktabr 2026-yil\nVersiya 1.0\nAkademik texnik hisobot; mustaqil sertifikatlash emas.');doc.add_page_break()
doc.add_heading('Mundarija',1)
for t in headers:doc.add_paragraph(t,style='Normal')
def hyperlink(par,text,url):
    e=OxmlElement('w:hyperlink');e.set(qn('r:id'),par.part.relate_to(url,RT.HYPERLINK,is_external=True));r=OxmlElement('w:r');pr=OxmlElement('w:rPr');co=OxmlElement('w:color');co.set(qn('w:val'),'1D4ED8');pr.append(co);r.append(pr);tt=OxmlElement('w:t');tt.text=text;r.append(tt);e.append(r);par._p.append(e)
def wrap_hashes(value):
    return re.sub(r'\b[a-f0-9]{40,64}\b',lambda m:'\u200b'.join(m.group()[i:i+8] for i in range(0,len(m.group()),8)),value)
def inline(par,markup):
    ss=BeautifulSoup(markup,'html.parser')
    for node in ss.contents:
        if isinstance(node,NavigableString):par.add_run(wrap_hashes(str(node)))
        elif node.name=='a':hyperlink(par,node.get_text(),node.get('href',''))
        else:
            run=par.add_run(wrap_hashes(node.get_text()));run.bold=node.name in ['b','strong'];run.italic=node.name in ['em','i']
ti=0
for kind,v in blocks:
    if kind=='h2':doc.add_page_break();doc.add_heading(v,1)
    elif kind=='h3':doc.add_heading(v,2)
    elif kind in ['p','note']:
        par=doc.add_paragraph();inline(par,v)
        if kind=='note':
            shade=OxmlElement('w:shd');shade.set(qn('w:fill'),'EFF6FF');par._p.get_or_add_pPr().append(shade)
    elif kind=='code':
        par=doc.add_paragraph(v)
        for run in par.runs:run.font.name='DejaVu Sans Mono';run.font.size=Pt(8)
    elif kind=='figure':doc.add_picture(str(AS/v[0]),width=Cm(17.2));doc.add_paragraph(v[1],style='Caption')
    elif kind=='table':
        ti+=1;title,heads,rr=v;doc.add_paragraph(f'{ti}-jadval. {title}',style='Caption');tab=doc.add_table(rows=1,cols=len(heads));tab.style='Light Shading Accent 1'
        for cell,t in zip(tab.rows[0].cells,heads):cell.text=t
        repeat=OxmlElement('w:tblHeader');tab.rows[0]._tr.get_or_add_trPr().append(repeat)
        for row in rr:
            cells=tab.add_row().cells
            for cell,t in zip(cells,row):cell.text=wrap_hashes(t)
        for row in tab.rows:
            no_split=OxmlElement('w:cantSplit');row._tr.get_or_add_trPr().append(no_split)
            for cell in row.cells:
                for par in cell.paragraphs:
                    par.paragraph_format.space_after=Pt(4)
                    for run in par.runs:run.font.size=Pt(8)
        doc.add_paragraph()
doc.save(OUT/(NAME+'.docx'))
from pypdf import PdfReader
reader=PdfReader(OUT/(NAME+'.pdf'));textall='\n'.join(p.extract_text() or '' for p in reader.pages)
stats={'pages':len(reader.pages),'sections':len(headers),'tables':ti,'figures':6,'references':len(refs),'apk_rows':len(rows),'training_files':len(training_files),'features':len(M['features']),'llm_examples':len(pilot),'software_dependency_rows':len(deps),'word_count_approx':len(BeautifulSoup(''.join(body),'html.parser').get_text(' ').split()),'pdf_text_characters':len(textall),'source_cutoff':'2026-10-23','detector_changed_for_document':False}
(OUT/'document_statistics.json').write_text(json.dumps(stats,ensure_ascii=False,indent=2));(OUT/'pdf_extracted_text.txt').write_text(textall)
print(json.dumps(stats,ensure_ascii=False,indent=2))
