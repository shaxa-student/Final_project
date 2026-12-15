"""Interface translations: English source -> (Uzbek Latin, Russian).

Source of truth for apps/web/components/i18n-uz.ts and i18n-ru.ts. Regenerate with:
    python scripts/i18n_table.py
Uzbek uses the official Latin alphabet with oʻ / gʻ (U+02BB) and the tutuq belgisi ʼ (U+02BC).
"""

import json
from pathlib import Path

T = {
    # Backend analysis content: evidence types and fixed finding titles (translated in the UI
    # by exact match; analyzers keep English as the canonical evidence language).
    "Learned Android code classification": (
        "Android kodining oʻrganilgan tasnifi",
        "Обученная классификация кода Android",
    ),
    "Public malware catalog hash match": (
        "Ommaviy zararli dasturlar katalogida xesh mosligi",
        "Совпадение хеша в публичном каталоге вредоносных программ",
    ),
    "Antivirus signature detection": (
        "Antivirus imzosi boʻyicha aniqlash",
        "Обнаружение по сигнатуре антивируса",
    ),
    "Independent static correlation": ("Mustaqil statik korrelyatsiya", "Независимая статическая корреляция"),
    "YARA rule match": ("YARA qoidasi mosligi", "Совпадение с правилом YARA"),
    "Runtime-confirmed behavior": (
        "Ishga tushirishda tasdiqlangan xatti-harakat",
        "Поведение, подтверждённое при запуске",
    ),
    "No configured high-risk static signals matched. This does not establish safety.": (
        "Sozlangan yuqori xavfli statik belgilardan hech biri mos kelmadi. Bu xavfsizlikni isbotlamaydi.",
        "Ни один из настроенных статических признаков высокого риска не сработал. Это не доказывает безопасность.",
    ),
    "APK archive was deliberately malformed to hinder analysis": (
        "Tahlilga toʻsqinlik qilish uchun APK arxivi atayin buzilgan",
        "Архив APK намеренно повреждён, чтобы помешать анализу",
    ),
    "A network-input handler reaches Android accessibility control": (
        "Tarmoqdan maʼlumot oluvchi kod Android maxsus imkoniyatlar boshqaruviga yetib boradi",
        "Обработчик сетевых данных достигает управления специальными возможностями Android",
    ),
    "Clipboard and credential collection reach a shared HTTP request in a push-enabled app": (
        "Push-xabarli ilovada bufer va login-parol yigʻish bitta HTTP soʻroviga yetib boradi",
        "В приложении с push-сообщениями сбор буфера обмена и учётных данных ведёт к общему HTTP-запросу",
    ),
    "Decryption and indirect execution share a method": (
        "Shifrni ochish va bilvosita ishga tushirish bitta metodda",
        "Расшифровка и косвенный запуск кода в одном методе",
    ),
    "An embedded APK has independently elevated code risk": (
        "Ichiga joylangan APK kodining xavfi mustaqil ravishda yuqori",
        "Встроенный APK независимо показывает повышенный риск кода",
    ),
    "Background service combines message access, recording, SMS sending and network control": (
        "Fon xizmati xabarlarga kirish, yozib olish, SMS yuborish va tarmoq boshqaruvini birlashtiradi",
        "Фоновая служба сочетает доступ к сообщениям, запись, отправку SMS и сетевое управление",
    ),
    "SMS content and an HTTP output stream share a matched code flow": (
        "SMS mazmuni va HTTP chiqish oqimi bitta kod oqimida",
        "Содержимое SMS и исходящий HTTP-поток в одном потоке кода",
    ),
    "Incoming SMS content feeds a matched SMS sending flow": (
        "Kiruvchi SMS mazmuni SMS yuborish oqimiga uzatiladi",
        "Содержимое входящих SMS передаётся в поток отправки SMS",
    ),
    "Network retrieval and SMS sending share a matched code flow": (
        "Tarmoqdan olish va SMS yuborish bitta kod oqimida",
        "Получение данных из сети и отправка SMS в одном потоке кода",
    ),
    "Multiple private-data collection paths reach network sends alongside microphone and screen-text capture": (
        "Shaxsiy maʼlumotlarni yigʻishning bir necha yoʻli tarmoqqa yuborishga, mikrofon va ekran matnini olishga yetib boradi",
        "Несколько путей сбора личных данных ведут к отправке в сеть вместе с записью микрофона и текста экрана",
    ),
    "Notification content reaches cloud writes alongside alert suppression and uploaded form inputs": (
        "Bildirishnoma mazmuni bulutga yoziladi, ogohlantirishlar yashiriladi va forma maʼlumotlari yuklanadi",
        "Содержимое уведомлений записывается в облако вместе с подавлением оповещений и выгрузкой данных форм",
    ),
    "Structured data supplies SMS destination and body in a database-reading app with accessibility control": (
        "Maʼlumotlar bazasini oʻqiydigan, maxsus imkoniyatlarni boshqaradigan ilovada SMS qabul qiluvchisi va matni tuzilgan maʼlumotdan olinadi",
        "В приложении, читающем базу данных и управляющем спецвозможностями, адресат и текст SMS берутся из структурированных данных",
    ),
    "A loaded extortion page has a native bridge reaching personal-data collection": (
        "Yuklangan tovlamachilik sahifasida shaxsiy maʼlumotlarni yigʻishga yetadigan native koʻprik bor",
        "Загруженная страница вымогательства имеет нативный мост к сбору личных данных",
    ),
    "A loaded payment-to-unlock screen accompanies background file encryption and deletion": (
        "Toʻlov evaziga qulfdan chiqarish ekrani fonda fayllarni shifrlash va oʻchirish bilan birga keladi",
        "Экран «заплатите за разблокировку» сопровождается фоновым шифрованием и удалением файлов",
    ),
    "User files were destroyed and replaced by transformed copies in independent fresh guests": (
        "Mustaqil toza muhitlarda foydalanuvchi fayllari yoʻq qilinib, oʻzgartirilgan nusxalarga almashtirildi",
        "В независимых чистых средах файлы пользователя уничтожены и заменены преобразованными копиями",
    ),
    "Ransomware-like file destruction observed at runtime": (
        "Ishga tushirishda toʻlov talab qiluvchi dasturga xos fayl yoʻq qilinishi kuzatildi",
        "При запуске замечено уничтожение файлов, характерное для вымогателей",
    ),
    "Application is debuggable": ("Ilova debug rejimida", "Приложение доступно для отладки"),
    "Exported component lacks a manifest permission": (
        "Tashqi ilovalar uchun ochiq komponent ruxsat bilan himoyalanmagan",
        "Экспортированный компонент не защищён разрешением в манифесте",
    ),
    "Certificate trust check returns without validation": (
        "Sertifikat ishonchliligi tekshirilmasdan qabul qilinadi",
        "Проверка доверия к сертификату завершается без проверки",
    ),
    "Method references a weak or ECB cipher configuration": (
        "Metod zaif yoki ECB shifrlash sozlamasidan foydalanadi",
        "Метод использует слабую или ECB-настройку шифрования",
    ),
    # Dynamic finding titles: templates matched in apps/web/components/i18n.tsx ({n}/{x} slots).
    "Accessibility control combined with {n} device-control capabilities (banking-trojan/RAT pattern)": (
        "Maxsus imkoniyatlar boshqaruvi {n} ta qurilmani boshqarish imkoniyati bilan birga (bank trojani/RAT belgisi)",
        "Управление спецвозможностями вместе с {n} возможностями управления устройством (признак банковского трояна/RAT)",
    ),
    "App protection/analysis resistance: {x}": (
        "Ilova himoyasi / tahlilga qarshilik: {x}",
        "Защита приложения / противодействие анализу: {x}",
    ),
    # Automatic AI assessment: sentence templates from services/ai/automatic.py ({name} = value).
    "Android inspection of {package} found {urls} URL literals and {count} security findings.": (
        "{package} ilovasining Android tekshiruvi {urls} ta URL satri va {count} ta xavfsizlik topilmasini aniqladi.",
        "Проверка Android-приложения {package} обнаружила {urls} URL-строк и {count} замечаний по безопасности.",
    ),
    "Android runtime analysis is {status}. No successful execution evidence is available from this attempt; keep the APK isolated and review the coverage failure.": (
        "Android ishga tushirish tahlili holati: {status}. Bu urinishdan muvaffaqiyatli ishga tushirish dalili yoʻq; APKni izolyatsiyada saqlang va qamrov xatosini koʻrib chiqing.",
        "Статус анализа при запуске Android: {status}. Успешных данных о выполнении в этой попытке нет; держите APK в изоляции и проверьте сбой покрытия.",
    ),
    "Any recorded timing interventions belong only to this follow-up; recovered content and URL literals do not prove malicious intent.": (
        "Qayd etilgan vaqt aralashuvlari faqat shu qoʻshimcha tekshiruvga tegishli; tiklangan mazmun va URL satrlari zararli niyatni isbotlamaydi.",
        "Зафиксированные вмешательства по времени относятся только к этой дополнительной проверке; восстановленное содержимое и URL-строки не доказывают злой умысел.",
    ),
    "ClamAV detected {name}. Keep this file quarantined; this is a local antivirus signature result.": (
        "ClamAV {name} ni aniqladi. Bu faylni izolyatsiyada saqlang; bu mahalliy antivirus imzosi natijasi.",
        "ClamAV обнаружил {name}. Держите файл в карантине; это результат локальной антивирусной сигнатуры.",
    ),
    "ClamAV found no matching antivirus signature. This does not establish that the file is safe.": (
        "ClamAV mos antivirus imzosini topmadi. Bu fayl xavfsiz ekanini isbotlamaydi.",
        "ClamAV не нашёл подходящей антивирусной сигнатуры. Это не доказывает, что файл безопасен.",
    ),
    "Coverage gaps: {gaps}": ("Qamrovdagi boʻshliqlar: {gaps}", "Пробелы в покрытии: {gaps}"),
    "Few configured risk signals matched; safety remains unconfirmed.": (
        "Sozlangan xavf belgilaridan kam qismi mos keldi; xavfsizlik tasdiqlanmagan.",
        "Сработало мало настроенных признаков риска; безопасность не подтверждена.",
    ),
    "Incomplete checks: {checks}": (
        "Toʻliq bajarilmagan tekshiruvlar: {checks}",
        "Незавершённые проверки: {checks}",
    ),
    "Independent static analysis flagged: {titles}. This finding does not rely on antivirus signatures; execution and intent remain unconfirmed.": (
        "Mustaqil statik tahlil quyidagilarni aniqladi: {titles}. Bu xulosa antivirus imzolariga tayanmaydi; ishga tushishi va niyati tasdiqlanmagan.",
        "Независимый статический анализ выявил: {titles}. Этот вывод не зависит от антивирусных сигнатур; выполнение и намерение не подтверждены.",
    ),
    "Instrumented follow-up: {status}; {payloads} captured plaintext/DEX buffers and {interventions} recorded timing interventions.": (
        "Instrumentli qoʻshimcha tekshiruv: {status}; {payloads} ta ochiq matn/DEX buferi olindi va {interventions} ta vaqt aralashuvi qayd etildi.",
        "Инструментированная проверка: {status}; перехвачено буферов открытого текста/DEX: {payloads}, вмешательств по времени: {interventions}.",
    ),
    "Internet access was blocked; guest traffic alone does not confirm C2 or attribute a destination to the app.": (
        "Internetga kirish bloklangan edi; virtual qurilma trafigining oʻzi C2 serverni tasdiqlamaydi va manzilni ilovaga bogʻlamaydi.",
        "Доступ в интернет был заблокирован; сам по себе трафик гостевой системы не подтверждает C2 и не связывает адрес с приложением.",
    ),
    "It recorded {events} log events and {dns} DNS names.": (
        "{events} ta jurnal hodisasi va {dns} ta DNS nomi qayd etildi.",
        "Записано событий журнала: {events}, DNS-имён: {dns}.",
    ),
    "Requested sensitive access: {names}.": (
        "Soʻralgan maxfiy ruxsatlar: {names}.",
        "Запрошен чувствительный доступ: {names}.",
    ),
    "Several risk signals need review.": (
        "Bir nechta xavf belgilari tekshirilishi kerak.",
        "Несколько признаков риска требуют проверки.",
    ),
    "The Android VM installed {package} and observed it for {seconds} seconds.": (
        "Android virtual qurilmasi {package} ni oʻrnatdi va uni {seconds} soniya kuzatdi.",
        "Виртуальная машина Android установила {package} и наблюдала за ним {seconds} с.",
    ),
    "The heuristic risk score is {score}/100.": (
        "Evristik xavf balli: {score}/100.",
        "Эвристическая оценка риска: {score}/100.",
    ),
    "The learned Android code classifier (training through {year}) flags elevated statistical risk using permissions and API references, independently of antivirus signatures or known hashes. This is a model prediction, not confirmed malicious execution.": (
        "Oʻrgatilgan Android kod klassifikatori ({year} yilgacha boʻlgan maʼlumotlarda oʻqitilgan) ruxsatlar va API murojaatlari asosida, antivirus imzolari yoki maʼlum xeshlardan mustaqil ravishda, yuqori statistik xavfni belgiladi. Bu model bashorati, zararli harakat tasdiqlangani emas.",
        "Обученный классификатор кода Android (данные до {year} г.) указывает на повышенный статистический риск по разрешениям и вызовам API, независимо от антивирусных сигнатур и известных хешей. Это прогноз модели, а не подтверждённое вредоносное выполнение.",
    ),
    "The learned classifier abstained because usable model evidence was unavailable.": (
        "Yaroqli model maʼlumotlari boʻlmagani uchun oʻrgatilgan klassifikator xulosa bermadi.",
        "Обученный классификатор воздержался от оценки: пригодных данных для модели не было.",
    ),
    "The local MalwareBazaar Android catalog lists this exact APK hash as malware. This is a public provider assertion, separate from local code analysis.": (
        "Mahalliy MalwareBazaar Android katalogida aynan shu APK xeshi zararli dastur sifatida koʻrsatilgan. Bu ommaviy manbaning daʼvosi, mahalliy kod tahlilidan alohida.",
        "Локальный каталог MalwareBazaar для Android отмечает именно этот хеш APK как вредоносный. Это утверждение публичного источника, отдельное от локального анализа кода.",
    ),
    "The uploaded file is a {format} file. Static analysis inspected its contents without executing it.": (
        "Yuklangan fayl {format} formatida. Statik tahlil uning mazmunini ishga tushirmasdan tekshirdi.",
        "Загруженный файл имеет формат {format}. Статический анализ проверил его содержимое без запуска.",
    ),
    "These are static security observations, not proof of malware or C2 traffic.": (
        "Bular statik xavfsizlik kuzatuvlari, zararli dastur yoki C2 trafigining isboti emas.",
        "Это статические наблюдения по безопасности, а не доказательство вредоносности или C2-трафика.",
    ),
    "Visibility concerns: {titles}.": (
        "Koʻrinishni cheklovchi belgilar: {titles}.",
        "Признаки сокрытия: {titles}.",
    ),
    "YARA matched {rules}. These are static signature findings, not observed behavior.": (
        "YARA mos keldi: {rules}. Bular statik imzo natijalari, kuzatilgan xatti-harakat emas.",
        "Сработали правила YARA: {rules}. Это статические сигнатурные результаты, а не наблюдаемое поведение.",
    ),
    "{titles}.": ("{titles}.", "{titles}."),
    "Likely malicious": ("Ehtimol zararli", "Вероятно вредоносное"),
    "Android security weaknesses need review": (
        "Android xavfsizlik zaifliklarini koʻrib chiqish kerak",
        "Слабые места безопасности Android требуют проверки",
    ),
    "Suspicious — investigate further": (
        "Shubhali — qoʻshimcha tekshiring",
        "Подозрительно — нужна дополнительная проверка",
    ),
    "Insufficient evidence for a reliable verdict": (
        "Ishonchli xulosa uchun dalillar yetarli emas",
        "Недостаточно данных для надёжного вердикта",
    ),
    "Few static warning signs; safety is unconfirmed": (
        "Statik ogohlantirish belgilari kam; xavfsizlik tasdiqlanmagan",
        "Мало статических признаков угрозы; безопасность не подтверждена",
    ),
    "AI judgment from verified Android static and isolated VM observations.": (
        "Tasdiqlangan Android statik tahlili va izolyatsiyalangan virtual qurilma kuzatuvlari asosidagi AI xulosasi.",
        "Вывод ИИ на основе проверенного статического анализа Android и наблюдений в изолированной ВМ.",
    ),
    "Early AI judgment from verified static findings; the isolated VM run is still in progress and an updated assessment will follow.": (
        "Tasdiqlangan statik natijalar asosidagi dastlabki AI xulosasi; izolyatsiyalangan virtual qurilmadagi sinov davom etmoqda, yangilangan baho keyinroq beriladi.",
        "Предварительный вывод ИИ по проверенным статическим данным; запуск в изолированной ВМ ещё идёт, обновлённая оценка последует.",
    ),
    "AI judgment from verified static findings; behavior has not been observed.": (
        "Tasdiqlangan statik natijalar asosidagi AI xulosasi; xatti-harakat kuzatilmagan.",
        "Вывод ИИ по проверенным статическим данным; поведение не наблюдалось.",
    ),
    "Short sandbox observation does not exercise every app path or establish safety.": (
        "Qisqa sandbox kuzatuvi ilovaning barcha yoʻllarini sinamaydi va xavfsizlikni isbotlamaydi.",
        "Короткое наблюдение в песочнице не проверяет все пути приложения и не доказывает безопасность.",
    ),
    "Static inspection does not establish how the file behaves when executed.": (
        "Statik tekshiruv fayl ishga tushirilganda qanday harakat qilishini aniqlamaydi.",
        "Статическая проверка не показывает, как файл ведёт себя при запуске.",
    ),
    "AI reasoning hypotheses are generated by the local model and shown in English.": (
        "AI mulohaza farazlari mahalliy model tomonidan yaratiladi va ingliz tilida koʻrsatiladi.",
        "Гипотезы рассуждений ИИ создаются локальной моделью и показываются на английском.",
    ),
    # PDF/HTML report (services/reports/report.html) and backend sentences it shows via c().
    "DROIDLENS / ANDROID MALWARE ANALYSIS": (
        "DROIDLENS / ANDROID ZARARLI DASTURLAR TAHLILI",
        "DROIDLENS / АНАЛИЗ ВРЕДОНОСНЫХ ПРОГРАММ ANDROID",
    ),
    "ANDROID MALWARE ANALYSIS": ("ANDROID ZARARLI DASTURLAR TAHLILI", "АНАЛИЗ ВРЕДОНОСНЫХ ПРОГРАММ ANDROID"),
    "Android assessment": ("Android tahlili", "Анализ Android"),
    "Analysis report": ("Tahlil hisoboti", "Отчёт об анализе"),
    "Android security assessment": ("Android xavfsizlik tahlili", "Анализ безопасности Android"),
    "Key findings, analysis coverage and supporting evidence.": (
        "Asosiy natijalar, tahlil qamrovi va dalillar.",
        "Основные результаты, охват анализа и доказательства.",
    ),
    "Technical details from analysis tools (rule explanations, code paths, AI hypotheses) are shown in English.": (
        "Tahlil vositalarining texnik tafsilotlari (qoida izohlari, kod yoʻllari, AI farazlari) ingliz tilida keltirilgan.",
        "Технические подробности инструментов анализа (пояснения правил, пути в коде, гипотезы ИИ) приведены на английском.",
    ),
    "Evidence assessment": ("Dalillar tahlili", "Анализ доказательств"),
    "Triage score": ("Xavf balli", "Оценка риска"),
    "A triage score, not a probability of malware. No detection does not establish safety.": (
        "Bu xavf balli, zararli dastur ehtimoli emas. Tahdid topilmagani xavfsizlikni isbotlamaydi.",
        "Это оценка риска, а не вероятность вредоносности. Отсутствие обнаружений не доказывает безопасность.",
    ),
    "Static stages": ("Statik bosqichlar", "Статические этапы"),
    "complete": ("bajarildi", "завершено"),
    "Completion does not imply full coverage": (
        "Bajarilgani toʻliq qamrovni bildirmaydi",
        "Завершение не означает полного охвата",
    ),
    "Runtime": ("Dinamik tahlil", "Динамический анализ"),
    "See runtime observations": ("Dinamik tahlil boʻlimiga qarang", "См. раздел динамического анализа"),
    "Details excluded from this export": (
        "Tafsilotlar ushbu hisobotga kiritilmagan",
        "Подробности не включены в этот отчёт",
    ),
    "Evidence review; no score authority": (
        "Dalillarni koʻrib chiqadi; ballga taʼsir qilmaydi",
        "Проверяет доказательства; не влияет на оценку",
    ),
    "Excluded from this export": ("Ushbu hisobotga kiritilmagan", "Не включено в этот отчёт"),
    "At a glance": ("Qisqacha", "Кратко"),
    "No risk finding is available in this assessment. Review the analysis coverage.": (
        "Ushbu tahlilda xavf belgisi topilmadi. Tahlil qamrovini koʻrib chiqing.",
        "В этом анализе признаков риска не найдено. Проверьте охват анализа.",
    ),
    "Coverage requires review.": ("Qamrovni tekshirish kerak.", "Требуется проверка охвата."),
    "Recorded coverage gaps:": ("Qayd etilgan qamrov kamchiliklari:", "Зафиксированные пробелы в охвате:"),
    "Full limitations accompany the findings.": (
        "Barcha cheklovlar natijalar bilan birga keltirilgan.",
        "Все ограничения приведены вместе с результатами.",
    ),
    "Automatic analyst summary": ("Avtomatik tahlil xulosasi", "Автоматическое заключение"),
    "File identity": ("Fayl maʼlumotlari", "Данные файла"),
    "Analysis coverage": ("Tahlil qamrovi", "Охват анализа"),
    "Extracted indicators": ("Ajratib olingan indikatorlar", "Извлечённые индикаторы"),
    "Runtime observations": ("Dinamik tahlil natijalari", "Результаты динамического анализа"),
    "risk points": ("xavf balli", "баллов риска"),
    "No completed risk assessment is available for this run.": (
        "Ushbu tahlil uchun yakunlangan xavf bahosi mavjud emas.",
        "Для этого анализа нет завершённой оценки риска.",
    ),
    "Automatic AI summary": ("Avtomatik AI xulosasi", "Автоматическое заключение ИИ"),
    "No model conclusion is implied.": ("Model xulosasi mavjud emas.", "Заключение модели отсутствует."),
    "evidence excerpts": ("ta dalil parchasi", "фрагментов доказательств"),
    "AI reasoning": ("AI mulohazasi", "Рассуждение ИИ"),
    "Possible legitimate use": ("Mumkin boʻlgan qonuniy foydalanish", "Возможное законное использование"),
    "Verify next": ("Keyingi tekshiruv", "Что проверить дальше"),
    "Source evidence": ("Manba dalillar", "Исходные доказательства"),
    "Source facts are preserved in the AI evidence appendix and JSON export.": (
        "Manba maʼlumotlar AI dalillari ilovasida va JSON faylida saqlangan.",
        "Исходные данные сохранены в приложении с доказательствами ИИ и в JSON.",
    ),
    "Candidate items omitted by the context budget:": (
        "Hajm cheklovi sababli tushirib qoldirilgan elementlar:",
        "Элементы, пропущенные из-за ограничения объёма:",
    ),
    "Still unknown": ("Nomaʼlum qolgan", "Остаётся неизвестным"),
    "Recommended next steps": ("Tavsiya etilgan keyingi qadamlar", "Рекомендуемые дальнейшие шаги"),
    "Verified observations and separately labeled hypotheses from the local AI model; citations checked against stored evidence. Analyst review is still required.": (
        "Mahalliy AI modelining tekshirilgan kuzatuvlari va alohida belgilangan farazlari; havolalar saqlangan dalillar bilan solishtirilgan. Mutaxassis tekshiruvi baribir talab qilinadi.",
        "Проверенные наблюдения и отдельно отмеченные гипотезы локальной модели ИИ; ссылки сверены с сохранёнными доказательствами. Проверка специалистом всё равно необходима.",
    ),
    "Android application assessment": ("Android ilovasi tahlili", "Анализ Android-приложения"),
    "Package / target SDK": ("Paket / maqsadli SDK", "Пакет / целевой SDK"),
    "separate from malware triage; not a probability": (
        "zararli dastur bahosidan alohida; ehtimol emas",
        "отдельно от оценки вредоносности; не вероятность",
    ),
    "Structured inspection": ("Tuzilma tekshiruvi", "Проверка структуры"),
    "permissions": ("ruxsatlar", "разрешения"),
    "Severity / finding": ("Daraja / topilma", "Уровень / замечание"),
    "Source and interpretation": ("Manba va izoh", "Источник и пояснение"),
    "No configured Android security rule matched; this does not establish safety.": (
        "Android xavfsizlik qoidalaridan hech biri mos kelmadi; bu xavfsizlikni isbotlamaydi.",
        "Ни одно правило безопасности Android не сработало; это не доказывает безопасность.",
    ),
    "Signal": ("Belgi", "Признак"),
    "Meaning": ("Maʼnosi", "Значение"),
    "static API references; see runtime observations for execution evidence.": (
        "koddagi statik API murojaatlari; bajarilish dalillari dinamik tahlil boʻlimida.",
        "статические ссылки на API в коде; данные о выполнении — в разделе динамического анализа.",
    ),
    "Below alert threshold": ("Ogohlantirish chegarasidan past", "Ниже порога предупреждения"),
    "Incomplete model assessment": ("Model bahosi toʻliq emas", "Оценка модели неполная"),
    "Model / features": ("Model / belgilar", "Модель / признаки"),
    "Unavailable": ("Mavjud emas", "Недоступно"),
    "Influential feature": ("Taʼsirli belgi", "Влияющий признак"),
    "Observed / effect": ("Kuzatilgan / taʼsiri", "Наблюдение / влияние"),
    "Present": ("Mavjud", "Есть"),
    "Absent": ("Mavjud emas", "Нет"),
    "Raw output": ("Model natijasi", "Выход модели"),
    "threshold": ("chegara", "порог"),
    "These values are not malware probabilities.": (
        "Bu qiymatlar zararli dastur ehtimoli emas.",
        "Эти значения не являются вероятностью вредоносности.",
    ),
    "Filename": ("Fayl nomi", "Имя файла"),
    "Size / type": ("Hajm / tur", "Размер / тип"),
    "bytes": ("bayt", "байт"),
    "Review verdict": ("Xulosa", "Вердикт"),
    "Not human reviewed": ("Mutaxassis tomonidan tekshirilmagan", "Не проверено специалистом"),
    "Analysis run": ("Tahlil identifikatori", "Идентификатор анализа"),
    "Engine": ("Modul", "Модуль"),
    "Status": ("Holat", "Статус"),
    "Version and limitations": ("Versiya va cheklovlar", "Версия и ограничения"),
    "Independent static checks": ("Mustaqil statik tekshiruvlar", "Независимые статические проверки"),
    "No configured independent pattern matched. This does not establish safety.": (
        "Mustaqil qoidalardan hech biri mos kelmadi. Bu xavfsizlikni isbotlamaydi.",
        "Ни одно независимое правило не сработало. Это не доказывает безопасность.",
    ),
    "Signature and capability findings": ("Imzo va imkoniyat natijalari", "Сигнатуры и возможности"),
    "Source": ("Manba", "Источник"),
    "Finding": ("Topilma", "Результат"),
    "Local antivirus signature detection.": (
        "Mahalliy antivirus imzosi boʻyicha aniqlandi.",
        "Обнаружено по локальной антивирусной сигнатуре.",
    ),
    "Static signature match; family attribution requires review.": (
        "Statik imzo mosligi; dastur oilasini aniqlash tekshiruv talab qiladi.",
        "Совпадение статической сигнатуры; принадлежность к семейству требует проверки.",
    ),
    "Static capabilities can be benign or dual-use; they are not proof of execution. Complete rule evidence and mappings are in JSON.": (
        "Statik imkoniyatlar xavfsiz yoki ikki maqsadli boʻlishi mumkin; ular bajarilganini isbotlamaydi. Toʻliq maʼlumotlar JSON faylida.",
        "Статические возможности могут быть безопасными или двойного назначения; они не доказывают выполнение. Полные данные — в JSON.",
    ),
    "Deeper code analysis": ("Chuqur kod tahlili", "Углублённый анализ кода"),
    "These additional observations do not automatically change the malware score.": (
        "Bu qoʻshimcha kuzatuvlar xavf ballini avtomatik oʻzgartirmaydi.",
        "Эти дополнительные наблюдения не меняют оценку риска автоматически.",
    ),
    "Source-to-destination paths": ("Maʼlumot oqimi yoʻllari", "Пути потоков данных"),
    "modeled paths": ("modellashtirilgan yoʻllar", "смоделированные пути"),
    "Destination": ("Manzil", "Назначение"),
    "No structured paths available. This does not establish safety.": (
        "Tuzilgan yoʻllar mavjud emas. Bu xavfsizlikni isbotlamaydi.",
        "Структурированных путей нет. Это не доказывает безопасность.",
    ),
    "Native code": ("Native kod", "Нативный код"),
    "JNI entry points / coverage": ("JNI kirish nuqtalari / qamrov", "Точки входа JNI / охват"),
    "No native library analysis selected or available.": (
        "Native kutubxona tahlili tanlanmagan yoki mavjud emas.",
        "Анализ нативных библиотек не выбран или недоступен.",
    ),
    "Full paths and bounded decompilation are retained in JSON.": (
        "Toʻliq yoʻllar va dekompilyatsiya natijalari JSON faylida saqlangan.",
        "Полные пути и результаты декомпиляции сохранены в JSON.",
    ),
    "Candidate strings, not observed connections or confirmed C2. Showing up to 100 URL indicators followed by up to 30 other indicators. Full source locations are in JSON.": (
        "Bular koddagi satrlar, kuzatilgan ulanishlar yoki tasdiqlangan C2 server emas. 100 tagacha URL va 30 tagacha boshqa indikator koʻrsatilgan. Toʻliq maʼlumotlar JSON faylida.",
        "Это строки из кода, а не наблюдаемые соединения или подтверждённый C2. Показано до 100 URL и до 30 других индикаторов. Полные данные — в JSON.",
    ),
    "Provider assertion": ("Manba xulosasi", "Заключение источника"),
    "Engines reporting malicious": ("Zararli deb topgan antiviruslar", "Антивирусы, признавшие вредоносным"),
    "External lookups not performed. No reputation verdict is available.": (
        "Tashqi tekshiruv bajarilmagan. Tashqi baho mavjud emas.",
        "Внешняя проверка не выполнялась. Внешней оценки нет.",
    ),
    "Android runtime observation": ("Android dinamik tahlili", "Динамический анализ Android"),
    "Android VM job": ("Virtual qurilma vazifasi", "Задание виртуальной машины"),
    "Package / guest": ("Paket / virtual qurilma", "Пакет / виртуальная машина"),
    "Observation window": ("Kuzatuv davomiyligi", "Длительность наблюдения"),
    "seconds; fresh disposable guest": (
        "soniya; har safar yangi virtual qurilma",
        "с; каждый раз новая виртуальная машина",
    ),
    "Captured events": ("Qayd etilgan hodisalar", "Зафиксированные события"),
    "internet and LAN access blocked": (
        "internet va lokal tarmoq bloklangan",
        "доступ в интернет и локальную сеть заблокирован",
    ),
    "Guided UI scenario incomplete: TimeoutExpired": (
        "Ilova oynalarini tekshirish uchun ajratilgan vaqt tugadi.",
        "Истекло время проверки экранов приложения.",
    ),
    "Guided UI scenario incomplete: RuntimeError": (
        "Ilova oynalarini tekshirish tugallanmadi.",
        "Проверка экранов приложения не завершена.",
    ),
    "Observer detach deadline exceeded": (
        "Kuzatuv vositasini uzish uchun ajratilgan vaqt tugadi.",
        "Истекло время ожидания отключения наблюдателя.",
    ),
    "Runtime payload capture was truncated by the byte budget": (
        "Hajm cheklovi sababli ishlash vaqtida yuklangan maʼlumotlarning faqat bir qismi saqlandi.",
        "Из-за ограничения размера сохранена только часть данных, загруженных при выполнении.",
    ),
    "UI exercise did not complete; interactive paths may be missing": (
        "Interfeys sinovi tugallanmadi. Ayrim amallar tekshirilmagan boʻlishi mumkin.",
        "Тест интерфейса не завершён. Часть действий могла остаться непроверенной.",
    ),
    "Baseline UI exercise did not complete": (
        "Oddiy ishga tushirishda interfeys sinovi tugallanmadi.",
        "При обычном запуске тест интерфейса не завершён.",
    ),
    "Baseline run": ("Oddiy ishga tushirish", "Обычный запуск"),
    "Process observed": ("Jarayon kuzatildi", "Процесс обнаружен"),
    "Process start unconfirmed": ("Jarayon boshlangani tasdiqlanmadi", "Запуск процесса не подтверждён"),
    "Android accepted the launch request but the app process start was not confirmed.": (
        "Android soʻrovni qabul qildi, ammo ilova jarayoni boshlangani tasdiqlanmadi.",
        "Android принял запрос, но запуск процесса приложения не подтверждён.",
    ),
    "The launcher activity did not start successfully; app behavior coverage is incomplete.": (
        "Ilovaning asosiy oynasi ochilmadi. Xatti-harakatlar toʻliq tekshirilmadi.",
        "Стартовый экран не открылся. Поведение приложения проверено не полностью.",
    ),
    "No matching app process remained at the end of observation.": (
        "Kuzatuv oxirida ilova jarayoni topilmadi.",
        "В конце наблюдения процесс приложения не обнаружен.",
    ),
    "Instrumented follow-up": ("Frida yordamida kuzatuv", "Наблюдение с помощью Frida"),
    "Separate execution with selected Java API hooks, bounded timing changes, and a permissive guest SELinux policy. Host containment remains active. Captured plaintext is evidence from the target process, not proof of C2 or malicious intent.": (
        "Tanlangan Java API funksiyalarini kuzatish bilan alohida ishga tushirish. Asosiy tizim izolyatsiyasi saqlanadi. Olingan maʼlumotlar ilova jarayonidan olingan, lekin C2 yoki zararli niyatni isbotlamaydi.",
        "Отдельный запуск с перехватом выбранных функций Java API. Изоляция основной системы сохраняется. Полученные данные взяты из процесса приложения, но не доказывают C2 или злой умысел.",
    ),
    "Observed content": ("Olingan maʼlumot", "Полученные данные"),
    "Recovered URLs / integrity": ("Topilgan URL / nazorat yigʻindisi", "Найденные URL / контрольная сумма"),
    "No payload bytes captured. This does not prove that no encrypted payload exists.": (
        "Maʼlumot olinmadi. Bu shifrlangan maʼlumot yoʻqligini isbotlamaydi.",
        "Данные не получены. Это не доказывает отсутствие зашифрованных данных.",
    ),
    "Requested → observed delay": ("Soʻralgan → haqiqiy kechikish", "Запрошенная → фактическая задержка"),
    "No selected delay was shortened.": (
        "Hech bir kechikish qisqartirilmadi.",
        "Ни одна задержка не была сокращена.",
    ),
    "Reproducible guest scenarios": (
        "Takrorlanadigan sinov ssenariylari",
        "Воспроизводимые сценарии проверки",
    ),
    "fresh starting state per phase": (
        "har bir bosqich toza holatdan boshlanadi",
        "каждый этап начинается с чистого состояния",
    ),
    "Fixtures contain synthetic data only.": (
        "Sinov fayllari faqat soxta maʼlumotlardan iborat.",
        "Тестовые файлы содержат только синтетические данные.",
    ),
    "none": ("yoʻq", "нет"),
    "File differences alone do not establish process attribution or malicious intent. Full before/after hashes are in JSON.": (
        "Fayllardagi oʻzgarishlarning oʻzi zararli niyatni isbotlamaydi. Toʻliq xesh qiymatlari JSON faylida.",
        "Изменения файлов сами по себе не доказывают злой умысел. Полные хеши — в JSON.",
    ),
    "Isolated HTTP simulation": ("Izolyatsiyalangan HTTP simulyatsiyasi", "Изолированная симуляция HTTP"),
    "recorded requests": ("qayd etilgan soʻrovlar", "зафиксировано запросов"),
    "No outbound forwarding; responses are synthetic empty JSON, not real server content.": (
        "Soʻrovlar tashqariga yuborilmaydi; javoblar soxta boʻsh JSON, haqiqiy server maʼlumoti emas.",
        "Запросы наружу не передаются; ответы — синтетический пустой JSON, а не данные реального сервера.",
    ),
    "Observed DNS requests": ("Kuzatilgan DNS soʻrovlari", "Наблюдаемые DNS-запросы"),
    "Requested name": ("Soʻralgan nom", "Запрошенное имя"),
    "Attribution": ("Tegishliligi", "Принадлежность"),
    "Guest traffic; app attribution and C2 unconfirmed": (
        "Virtual qurilma trafigi; ilovaga tegishliligi va C2 tasdiqlanmagan",
        "Трафик виртуальной машины; принадлежность приложению и C2 не подтверждены",
    ),
    "No DNS requests captured in this observation window.": (
        "Kuzatuv davomida DNS soʻrovlari qayd etilmadi.",
        "За время наблюдения DNS-запросов не зафиксировано.",
    ),
    "Network attempts": ("Tarmoq ulanishlari", "Сетевые подключения"),
    "Port / protocol": ("Port / protokol", "Порт / протокол"),
    "No IP attempts captured.": ("IP ulanishlar qayd etilmadi.", "IP-подключений не зафиксировано."),
    "Detailed process, service and event records are frozen in the JSON report. No observed traffic is automatically classified as C2.": (
        "Jarayonlar, xizmatlar va hodisalar haqidagi toʻliq maʼlumot JSON hisobotda. Kuzatilgan trafik avtomatik ravishda C2 deb hisoblanmaydi.",
        "Полные данные о процессах, службах и событиях — в отчёте JSON. Наблюдаемый трафик не считается C2 автоматически.",
    ),
    "Not performed. No runtime verdict is available.": (
        "Bajarilmagan. Dinamik tahlil natijasi mavjud emas.",
        "Не выполнялось. Результата динамического анализа нет.",
    ),
    "Additional AI investigations": ("Qoʻshimcha AI tahlillari", "Дополнительные анализы ИИ"),
    "Citation provenance": ("Dalillar manbasi", "Источник доказательств"),
    "Full cited facts, tool versions and source locations are frozen in the JSON export, including older runs and authorized comparison samples.": (
        "Keltirilgan dalillar, vosita versiyalari va manbalar JSON faylida toʻliq saqlangan.",
        "Приведённые доказательства, версии инструментов и источники полностью сохранены в JSON.",
    ),
    "Analyst notes": ("Mutaxassis izohlari", "Заметки специалиста"),
    "No analyst notes recorded.": ("Mutaxassis izohlari yoʻq.", "Заметок специалиста нет."),
    "AI evidence appendix": ("AI dalillari ilovasi", "Приложение: доказательства для ИИ"),
    "Stored evidence supplied to the model. These source facts are separate from the model’s interpretation.": (
        "Modelga berilgan saqlangan dalillar. Bu maʼlumotlar model izohidan alohida.",
        "Сохранённые доказательства, переданные модели. Эти данные отделены от интерпретации модели.",
    ),
    "Scope and limitations": ("Qamrov va cheklovlar", "Охват и ограничения"),
    "Selected sections": ("Tanlangan boʻlimlar", "Выбранные разделы"),
    "This report is an assessment of the available evidence, not a safety certificate.": (
        "Ushbu hisobot mavjud dalillarga asoslangan baho boʻlib, xavfsizlik sertifikati emas.",
        "Этот отчёт — оценка имеющихся доказательств, а не сертификат безопасности.",
    ),
    "Keep quarantined — high-risk evidence": (
        "Izolyatsiyada saqlang — yuqori xavf dalillari",
        "Держите в изоляции — признаки высокого риска",
    ),
    "Suspicious evidence — analyst review required": (
        "Shubhali dalillar — mutaxassis tekshiruvi kerak",
        "Подозрительные признаки — нужна проверка специалиста",
    ),
    "Inconclusive — important coverage is missing": (
        "Aniq xulosa yoʻq — muhim tekshiruvlar bajarilmagan",
        "Нет однозначного вывода — важные проверки не выполнены",
    ),
    "No detection in performed checks — safety unverified": (
        "Bajarilgan tekshiruvlarda tahdid topilmadi — xavfsizlik tasdiqlanmagan",
        "В выполненных проверках угроз нет — безопасность не подтверждена",
    ),
    "Keep this APK isolated; do not install it on a personal or production device based on this scan alone.": (
        "Ushbu APK faylni izolyatsiyada saqlang; faqat shu tekshiruv natijasiga tayanib uni shaxsiy yoki ish qurilmasiga oʻrnatmang.",
        "Держите этот APK в изоляции; не устанавливайте его на личное или рабочее устройство только на основании этой проверки.",
    ),
    "Review the available findings and coverage before using this APK.": (
        "Ushbu APK fayldan foydalanishdan oldin natijalar va tahlil qamrovini koʻrib chiqing.",
        "Перед использованием этого APK изучите результаты и охват анализа.",
    ),
    "Not assessed": ("Baholanmagan", "Не оценено"),
    "Not performed": ("Bajarilmagan", "Не выполнялось"),
    "Not generated": ("Yaratilmagan", "Не создано"),
    "not performed": ("bajarilmagan", "не выполнялось"),
    "Extracted indicators are candidates, not observed contacts or attributed C2.": (
        "Ajratib olingan indikatorlar taxminiy maʼlumot boʻlib, kuzatilgan ulanish yoki tasdiqlangan C2 emas.",
        "Извлечённые индикаторы — предположения, а не наблюдаемые соединения или подтверждённый C2.",
    ),
    "No detection is not proof of safety. Unavailable stages were not performed.": (
        "Tahdid topilmagani xavfsizlik isboti emas. Mavjud boʻlmagan bosqichlar bajarilmagan.",
        "Отсутствие обнаружений не доказывает безопасность. Недоступные этапы не выполнялись.",
    ),
    "No external submission is implied by this report.": (
        "Ushbu hisobot fayl tashqi xizmatlarga yuborilganini bildirmaydi.",
        "Этот отчёт не означает, что файл передавался внешним сервисам.",
    ),
    "Optional sections omitted by the analyst are not represented as negative findings.": (
        "Tanlanmagan boʻlimlar salbiy natija sifatida koʻrsatilmaydi.",
        "Невыбранные разделы не считаются отрицательным результатом.",
    ),
    # Report: stage/status names and frequent fixed analyzer and sandbox sentences.
    "metadata": ("metamaʼlumotlar", "метаданные"),
    "antivirus": ("antivirus", "антивирус"),
    "android": ("Android tuzilmasi", "структура Android"),
    "strings": ("satrlar", "строки"),
    "indicators": ("indikatorlar", "индикаторы"),
    "yara": ("YARA", "YARA"),
    "heuristics": ("xatti-harakat tahlili", "анализ поведения"),
    "concealment": ("yashirish belgilari", "признаки сокрытия"),
    "runtime": ("dinamik tahlil", "динамический анализ"),
    "missing": ("mavjud emas", "отсутствует"),
    "not_run": ("bajarilmagan", "не выполнялось"),
    "high_risk": ("yuqori xavf", "высокий риск"),
    "no_detection": ("tahdid topilmadi", "угроз не найдено"),
    "Other apps can address this component. Code-level authorization and exploitability require review; export alone does not prove a vulnerability.": (
        "Boshqa ilovalar bu komponentga murojaat qila oladi. Kod darajasidagi ruxsat tekshiruvini koʻrib chiqish kerak; ochiq komponentning oʻzi zaiflikni isbotlamaydi.",
        "Другие приложения могут обращаться к этому компоненту. Проверку прав в коде нужно изучить; сам по себе экспорт не доказывает уязвимость.",
    ),
    "A production build should disable debugging. This is a security setting, not malware attribution.": (
        "Ishchi versiyada debug rejimi oʻchirilgan boʻlishi kerak. Bu xavfsizlik sozlamasi, zararli dastur belgisi emas.",
        "В рабочей версии отладка должна быть отключена. Это настройка безопасности, а не признак вредоносности.",
    ),
    "Empty X509TrustManager.checkServerTrusted implementation; use/reachability is not established.": (
        "X509TrustManager.checkServerTrusted funksiyasi boʻsh; uning ishlatilishi aniqlanmagan.",
        "Пустая реализация X509TrustManager.checkServerTrusted; использование не установлено.",
    ),
    "Cipher.getInstance and a DES/ECB algorithm literal occur in the same method. Argument data flow and runtime use require review.": (
        "Bitta metodda Cipher.getInstance va DES/ECB algoritmi uchraydi. Maʼlumot oqimi va ishlatilishini tekshirish kerak.",
        "В одном методе встречаются Cipher.getInstance и алгоритм DES/ECB. Поток данных и использование требуют проверки.",
    ),
    "Known protection fingerprint; not proof of malware.": (
        "Maʼlum himoya vositasi belgisi; zararli dastur isboti emas.",
        "Признак известного средства защиты; не доказательство вредоносности.",
    ),
    "Primary app process and selected Java APIs only; native, child-process and unexecuted code remain unobserved.": (
        "Faqat ilovaning asosiy jarayoni va tanlangan Java API funksiyalari kuzatildi; native kod, qoʻshimcha jarayonlar va bajarilmagan kod kuzatilmagan.",
        "Наблюдались только основной процесс и выбранные функции Java API; нативный код, дочерние процессы и невыполненный код не наблюдались.",
    ),
    "Byte-array decryption results and in-memory DEX captures are bounded; custom/native crypto may escape these hooks.": (
        "Shifrdan ochilgan maʼlumotlar va xotiradagi DEX hajmi cheklangan; maxsus yoki native shifrlash kuzatuvdan chetda qolishi mumkin.",
        "Объём расшифрованных данных и DEX в памяти ограничен; собственное или нативное шифрование может остаться незамеченным.",
    ),
    "Only selected Java delays are shortened, at most 20 times. Wall-clock gates, server triggers and login flows remain unresolved.": (
        "Faqat tanlangan Java kechikishlari qisqartiriladi, koʻpi bilan 20 marta. Sana-vaqtga bogʻliq shartlar, server buyruqlari va login jarayonlari tekshirilmagan.",
        "Сокращаются только выбранные задержки Java, не более 20 раз. Условия по дате, команды сервера и вход в систему не проверялись.",
    ),
    "Instrumented timing differs from baseline behavior; observations do not prove malicious intent.": (
        "Kuzatuv vaqtidagi ishlash odatdagidan farq qiladi; kuzatuvlar zararli niyatni isbotlamaydi.",
        "При наблюдении поведение отличается от обычного; наблюдения не доказывают злой умысел.",
    ),
    "Only proxy-aware plain HTTP requests receive synthetic empty JSON; TLS CONNECT is rejected.": (
        "Faqat proksi orqali yuborilgan oddiy HTTP soʻrovlarga soxta boʻsh JSON javob beriladi; TLS ulanishlar rad etiladi.",
        "Синтетический пустой JSON получают только простые HTTP-запросы через прокси; TLS-соединения отклоняются.",
    ),
    "No internet/LAN access. Network packets include baseline, instrumentation and explicitly synthetic HTTP scenarios, plus Android background services; not automatically attributed C2.": (
        "Internet va lokal tarmoq yoʻq. Tarmoq paketlari barcha sinov bosqichlari va Android fon xizmatlariga tegishli; ular avtomatik ravishda C2 deb hisoblanmaydi.",
        "Нет доступа в интернет и локальную сеть. Сетевые пакеты относятся ко всем этапам проверки и фоновым службам Android; они не считаются C2 автоматически.",
    ),
    "Only selected Java APIs in the instrumented primary process are hooked; this is not complete behavior coverage.": (
        "Faqat asosiy jarayondagi tanlangan Java API funksiyalari kuzatiladi; bu xatti-harakatning toʻliq qamrovi emas.",
        "Перехватываются только выбранные функции Java API основного процесса; это не полный охват поведения.",
    ),
    # Result view: pipeline, AI card, attacker infrastructure (apps/web/components/overview.tsx).
    "Hide technical details": ("Texnik tafsilotlarni yashirish", "Скрыть технические подробности"),
    "Technical details for reverse engineers": (
        "Texnik tafsilotlar (reverse-muhandislar uchun)",
        "Технические подробности (для реверс-инженеров)",
    ),
    "Analysis progress": ("Tahlil jarayoni", "Ход анализа"),
    "Did not complete": ("Yakunlanmadi", "Не завершено"),
    "Parallel emulators": ("Parallel emulyatorlar", "Параллельные эмуляторы"),
    "AI CONCLUSION": ("AI XULOSASI", "ЗАКЛЮЧЕНИЕ ИИ"),
    "AI is studying the evidence…": ("AI dalillarni oʻrganmoqda…", "ИИ изучает доказательства…"),
    "Copy": ("Nusxa olish", "Копировать"),
    "Servers and keys used by the attacker": (
        "Hujumchi foydalanadigan serverlar va kalitlar",
        "Серверы и ключи злоумышленника",
    ),
    "Addresses found in the app": ("Ilovada topilgan manzillar", "Адреса, найденные в приложении"),
    "Contacted in sandbox": ("Sandboxda murojaat qilgan", "Обращение в песочнице"),
    "The AI did not mark any address as attacker infrastructure.": (
        "AI hech bir manzilni hujumchi serveri deb belgilamadi.",
        "ИИ не отметил ни один адрес как инфраструктуру злоумышленника.",
    ),
    "AI classification appears after the AI review.": (
        "AI tasnifi AI tahlilidan keyin chiqadi.",
        "Классификация ИИ появится после анализа ИИ.",
    ),
    "Other addresses and keys": ("Boshqa manzillar va kalitlar", "Другие адреса и ключи"),
    "Found in the app code or observed in the isolated sandbox. Block these addresses and report the keys; an address in the code does not prove a connection.": (
        "Ilova kodida topilgan yoki izolyatsiyalangan sandboxda kuzatilgan. Bu manzillarni bloklang va kalitlar haqida xabar bering; koddagi manzil ulanish boʻlganini isbotlamaydi.",
        "Найдено в коде приложения или замечено в изолированной песочнице. Заблокируйте эти адреса и сообщите о ключах; адрес в коде не доказывает подключение.",
    ),
    "Downloading your file from Telegram…": (
        "Faylingiz Telegramdan yuklab olinmoqda…",
        "Скачиваю файл из Telegram…",
    ),
    "File received: <b>{name}</b>. I will send the result here. Check progress with /status.": (
        "Fayl qabul qilindi: <b>{name}</b>. Natijani shu yerga yuboraman. Tahlil holati uchun /status buyrugʻini yuboring.",
        "Файл получен: <b>{name}</b>. Пришлю результат сюда. Ход анализа можно узнать через /status.",
    ),
    "No check found. Please send an APK.": (
        "Tahlil topilmadi. APK yuboring.",
        "Проверка не найдена. Отправьте APK.",
    ),
    "Please use /status in a private chat with me.": (
        "Menga shaxsiy chatda /status yuboring.",
        "Отправьте /status в личном чате со мной.",
    ),
    "I could not confirm the check. Use /status before resending the file.": (
        "Tahlil boshlanganini tasdiqlay olmadim. Faylni qayta yuborishdan oldin /status orqali tekshiring.",
        "Не удалось подтвердить запуск проверки. Перед повторной отправкой файла проверьте /status.",
    ),
    "File received": ("Fayl qabul qilindi", "Файл получен"),
    "Hash and archive safety check": (
        "Xesh va arxiv xavfsizligi tekshiruvi",
        "Проверка хеша и безопасности архива",
    ),
    "Static analysis": ("Statik tahlil", "Статический анализ"),
    "Code, permissions and signatures": ("Kod, ruxsatlar va imzolar", "Код, разрешения и сигнатуры"),
    "Three isolated Android emulators": (
        "Uchta izolyatsiyalangan Android emulyatori",
        "Три изолированных эмулятора Android",
    ),
    "Local model reads all evidence": (
        "Mahalliy model barcha dalillarni oʻqiydi",
        "Локальная модель читает все доказательства",
    ),
    "Verdict and report": ("Xulosa va hisobot", "Вердикт и отчёт"),
    "Normal run": ("Oddiy ishga tushirish", "Обычный запуск"),
    "Fake server": ("Soxta server", "Имитация сервера"),
    "Frida monitoring": ("Frida kuzatuvi", "Наблюдение Frida"),
    "Data theft channel": ("Maʼlumot oʻgʻirlash kanali", "Канал кражи данных"),
    "Attacker server": ("Hujumchi serveri", "Сервер злоумышленника"),
    "Needs checking": ("Tekshirish kerak", "Требует проверки"),
    "Not reviewed": ("Koʻrib chiqilmagan", "Не проверено"),
    "Ordinary service": ("Oddiy xizmat", "Обычный сервис"),
    "Library or documentation": ("Kutubxona yoki hujjat", "Библиотека или документация"),
    "ATTACKER INFRASTRUCTURE": ("HUJUMCHI INFRATUZILMASI", "ИНФРАСТРУКТУРА ЗЛОУМЫШЛЕННИКА"),
    "NETWORK ADDRESSES": ("TARMOQ MANZILLARI", "СЕТЕВЫЕ АДРЕСА"),
    "Telegram bot token": ("Telegram bot tokeni", "Токен Telegram-бота"),
    "Discord webhook": ("Discord webhook", "Discord webhook"),
    "Firebase database": ("Firebase maʼlumotlar bazasi", "База данных Firebase"),
    "Google API key": ("Google API kaliti", "Ключ Google API"),
    "AWS access key": ("AWS kirish kaliti", "Ключ доступа AWS"),
    "Private key": ("Maxfiy kalit", "Закрытый ключ"),
    "Hard-coded credential": ("Kodga yozilgan parol yoki kalit", "Пароль или ключ в коде"),
    "URL with embedded login": ("Login va parol yozilgan manzil", "Адрес со встроенным логином"),
    # Runtime highlights card (apps/web/components/runtime.tsx).
    "Decrypted or loaded payloads": (
        "Shifrdan ochilgan yoki yuklangan kod",
        "Расшифрованный или загруженный код",
    ),
    "capture events": ("ta ushlangan hodisa", "перехваченных событий"),
    "None captured": ("Ushlanmadi", "Не перехвачено"),
    "URLs recovered at runtime": ("Ishlash vaqtida topilgan URL lar", "URL, найденные при запуске"),
    "Not contacted; not attributed C2": (
        "Murojaat qilinmagan; C2 deb tasdiqlanmagan",
        "Не было обращения; не подтверждён как C2",
    ),
    "None observed": ("Kuzatilmadi", "Не замечено"),
    "Test files destroyed or changed": (
        "Yoʻq qilingan yoki oʻzgartirilgan sinov fayllari",
        "Уничтоженные или изменённые тестовые файлы",
    ),
    "new files": ("ta yangi fayl", "новых файлов"),
    "phases": ("bosqich", "этапов"),
    "Test files unchanged": ("Sinov fayllari oʻzgarmadi", "Тестовые файлы не изменились"),
    "Long delays shortened": ("Qisqartirilgan uzoq kechikishlar", "Сокращённые длительные задержки"),
    "Up to": ("Eng koʻpi", "До"),
    "None intercepted": ("Ushlanmadi", "Не перехвачено"),
    "Debugger checks": ("Debugger tekshiruvlari", "Проверки отладчика"),
    "Possible analysis awareness": ("Ilova tahlilni sezishi mumkin", "Приложение может распознавать анализ"),
    "Requests to the fake server": ("Soxta serverga soʻrovlar", "Запросы к имитации сервера"),
    "never forwarded": ("tashqariga yuborilmagan", "наружу не передавались"),
    "DNS names": ("ta DNS nomi", "DNS-имён"),
    "No DNS recorded": ("DNS qayd etilmadi", "DNS не зафиксирован"),
    "No network": ("Tarmoq yoʻq", "Без сети"),
    "Read-only root": ("Faqat oʻqish uchun tizim", "Система только для чтения"),
    "Capabilities dropped": ("Huquqlar olib tashlangan", "Привилегии отключены"),
    "Fresh guest": ("Toza emulyator", "Чистый эмулятор"),
    "Guest discarded": ("Emulyator oʻchirildi", "Эмулятор удалён"),
    # Indicators and settings pages.
    "Addresses and keys found in the analysed apps. An address in the code does not prove a connection.": (
        "Tahlil qilingan ilovalarda topilgan manzillar va kalitlar. Koddagi manzil ulanish boʻlganini isbotlamaydi.",
        "Адреса и ключи, найденные в проанализированных приложениях. Адрес в коде не доказывает подключение.",
    ),
    "Indicator view": ("Indikatorlar koʻrinishi", "Вид индикаторов"),
    "AI role": ("AI bahosi", "Оценка ИИ"),
    "Time": ("Vaqt", "Время"),
    "Action": ("Amal", "Действие"),
    "Object": ("Obyekt", "Объект"),
    "Useful addresses": ("Foydali manzillar", "Полезные адреса"),
    "Attacker infrastructure (AI)": ("Hujumchi infratuzilmasi (AI)", "Инфраструктура злоумышленника (ИИ)"),
    "All records": ("Barcha yozuvlar", "Все записи"),
    "No address has been marked as attacker infrastructure yet. Roles appear after the AI review of an analysis.": (
        "Hozircha hech bir manzil hujumchi infratuzilmasi deb belgilanmagan. Belgilar tahlilning AI tekshiruvidan keyin chiqadi.",
        "Пока ни один адрес не отмечен как инфраструктура злоумышленника. Отметки появляются после проверки анализа ИИ.",
    ),
    "No indicators match this view.": (
        "Bu koʻrinishga mos indikator yoʻq.",
        "Нет индикаторов для этого вида.",
    ),
    "Domain": ("Domen", "Домен"),
    "sample upload": ("namuna yuklandi", "загрузка образца"),
    "analysis start": ("tahlil boshlandi", "запуск анализа"),
    "analysis cancel": ("tahlil bekor qilindi", "отмена анализа"),
    "sandbox submit": ("sandboxga yuborildi", "отправка в песочницу"),
    "intelligence hash lookup": ("xesh tekshiruvi", "проверка хеша"),
    "workspace settings": ("ish maydoni sozlamalari", "настройки рабочего пространства"),
    "sample review": ("namuna koʻrib chiqildi", "проверка образца"),
    # Plain-language explanation (services/ai/explain.py).
    "This app is dangerous. Do not install it.": (
        "Bu ilova xavfli. Uni oʻrnatmang.",
        "Это приложение опасно. Не устанавливайте его.",
    ),
    "This app shows suspicious signs. Install it only if you trust where it came from.": (
        "Bu ilovada shubhali belgilar bor. Uni faqat manbasiga ishonsangizgina oʻrnating.",
        "В приложении есть подозрительные признаки. Устанавливайте его, только если доверяете источнику.",
    ),
    "There is not enough information for a reliable conclusion.": (
        "Ishonchli xulosa uchun maʼlumot yetarli emas.",
        "Недостаточно данных для надёжного вывода.",
    ),
    "No serious danger signs were found, but this is not a full guarantee.": (
        "Jiddiy xavf belgilari topilmadi, lekin bu toʻliq kafolat emas.",
        "Серьёзных признаков опасности не найдено, но это не полная гарантия.",
    ),
    "Delete the file and do not open it. If you already installed it: turn off the internet, uninstall the app, block your bank card through the bank and change your passwords.": (
        "Faylni oʻchiring va ochmang. Agar oʻrnatib boʻlgan boʻlsangiz: internetni oʻchiring, ilovani oʻchirib tashlang, bank orqali kartangizni bloklang va parollaringizni almashtiring.",
        "Удалите файл и не открывайте его. Если вы уже установили приложение: отключите интернет, удалите приложение, заблокируйте карту через банк и смените пароли.",
    ),
    "Install apps only from Google Play or the official website of the developer. If you are not sure, do not install this file.": (
        "Ilovalarni faqat Google Play yoki ishlab chiquvchining rasmiy saytidan oʻrnating. Ishonchingiz komil boʻlmasa, bu faylni oʻrnatmang.",
        "Устанавливайте приложения только из Google Play или с официального сайта разработчика. Если не уверены, не устанавливайте этот файл.",
    ),
    "Do not install the file until it has been checked again or you have confirmed its source.": (
        "Fayl qayta tekshirilmaguncha yoki manbasi tasdiqlanmaguncha uni oʻrnatmang.",
        "Не устанавливайте файл, пока он не будет проверен повторно или пока не подтвердите его источник.",
    ),
    "Still install apps only from trusted sources and watch which permissions they ask for.": (
        "Baribir ilovalarni faqat ishonchli manbalardan oʻrnating va ular qanday ruxsatlar soʻrashiga eʼtibor bering.",
        "Всё равно устанавливайте приложения только из надёжных источников и следите за запрашиваемыми разрешениями.",
    ),
    "The file name pretends to be a picture or document ({name}), but it is an Android app. Scammers use this trick in Telegram.": (
        "Fayl nomi rasm yoki hujjatdek koʻrsatilgan ({name}), lekin aslida bu Android ilovasi. Firibgarlar Telegramda shu usuldan foydalanadi.",
        "Имя файла выдаёт его за картинку или документ ({name}), но на самом деле это Android-приложение. Мошенники используют этот приём в Telegram.",
    ),
    "The antivirus recognised it as known malware ({name}).": (
        "Antivirus uni maʼlum zararli dastur sifatida tanidi ({name}).",
        "Антивирус распознал его как известную вредоносную программу ({name}).",
    ),
    "This exact file is listed in an international database of malicious apps.": (
        "Aynan shu fayl xalqaro zararli ilovalar bazasida roʻyxatga olingan.",
        "Именно этот файл внесён в международную базу вредоносных приложений.",
    ),
    "The app file was deliberately damaged so that antivirus and analysis programs cannot read it.": (
        "Ilova fayli antivirus va tahlil dasturlari oʻqiy olmasligi uchun ataylab buzilgan.",
        "Файл приложения намеренно повреждён, чтобы антивирусы и программы анализа не могли его прочитать.",
    ),
    "Our AI model found that the app's code is very similar to known malicious apps.": (
        "Sunʼiy intellekt modelimiz ilova kodi maʼlum zararli ilovalarga juda oʻxshashligini aniqladi.",
        "Наша модель ИИ определила, что код приложения очень похож на известные вредоносные приложения.",
    ),
    "It can take control of your phone: see everything on the screen and press buttons for you. Banking trojans use this to steal money.": (
        "U telefoningizni boshqara oladi: ekrandagi hamma narsani koʻradi va siz oʻrningizga tugmalarni bosadi. Bank troyanlari bundan pul oʻgʻirlash uchun foydalanadi.",
        "Оно может управлять вашим телефоном: видеть всё на экране и нажимать кнопки за вас. Банковские трояны используют это для кражи денег.",
    ),
    "It asks for special access that lets it see the screen and act for you.": (
        "Ekranni koʻrish va siz oʻrningizga harakat qilish imkonini beruvchi maxsus ruxsat soʻraydi.",
        "Оно запрашивает специальный доступ, позволяющий видеть экран и действовать за вас.",
    ),
    "It can act as a contactless bank card on your phone, a method used to pass card data to criminals.": (
        "Telefoningizni kontaktsiz bank kartasi sifatida ishlata oladi. Bu usul karta maʼlumotlarini jinoyatchilarga uzatish uchun ishlatiladi.",
        "Оно может использовать телефон как бесконтактную банковскую карту — так данные карты передают преступникам.",
    ),
    "It can make itself hard to remove from the phone.": (
        "Oʻzini telefondan oʻchirib tashlashni qiyinlashtira oladi.",
        "Оно может затруднить своё удаление с телефона.",
    ),
    "It can read your SMS messages, including confirmation codes sent by your bank.": (
        "SMS xabarlaringizni, jumladan bank yuboradigan tasdiqlash kodlarini oʻqiy oladi.",
        "Оно может читать ваши SMS, включая коды подтверждения от банка.",
    ),
    "It can send SMS messages from your number, including to paid numbers.": (
        "Sizning raqamingizdan SMS yubora oladi, jumladan pullik raqamlarga ham.",
        "Оно может отправлять SMS с вашего номера, в том числе на платные номера.",
    ),
    "It can show fake windows on top of other apps to ask for your login and password.": (
        "Login va parolingizni soʻrash uchun boshqa ilovalar ustidan soxta oyna ochishi mumkin.",
        "Оно может показывать поддельные окна поверх других приложений, чтобы выманить логин и пароль.",
    ),
    "It can download and install other apps on your phone.": (
        "Telefoningizga boshqa ilovalarni yuklab oʻrnata oladi.",
        "Оно может скачивать и устанавливать на телефон другие приложения.",
    ),
    "It can read all your notifications, including messages and bank alerts.": (
        "Barcha bildirishnomalaringizni, jumladan xabarlar va bank ogohlantirishlarini oʻqiy oladi.",
        "Оно может читать все ваши уведомления, включая сообщения и оповещения банка.",
    ),
    "It can read your contact list.": (
        "U kontaktlaringiz roʻyxatini oʻqiy oladi.",
        "Оно может читать список ваших контактов.",
    ),
    "It can see your call history.": (
        "U qoʻngʻiroqlar tarixini koʻra oladi.",
        "Оно может видеть историю ваших звонков.",
    ),
    "It can record sound through the microphone.": (
        "U mikrofon orqali ovoz yozib olishi mumkin.",
        "Оно может записывать звук через микрофон.",
    ),
    "It can use the camera.": ("U kameradan foydalana oladi.", "Оно может использовать камеру."),
    "It can track your location.": (
        "U joylashuvingizni kuzata oladi.",
        "Оно может отслеживать ваше местоположение.",
    ),
    "During the test it encrypted and deleted files, as ransomware does.": (
        "Sinov paytida u toʻlov talab qiluvchi dasturlar kabi fayllarni shifrlab, oʻchirib tashladi.",
        "Во время проверки оно зашифровало и удалило файлы, как это делают вымогатели.",
    ),
    "It contains the address of a server used by attackers: {host}.": (
        "Unda hujumchilar foydalanadigan server manzili bor: {host}.",
        "В нём есть адрес сервера злоумышленников: {host}.",
    ),
    "It contains a {channel} used to send stolen data to the attacker.": (
        "Unda oʻgʻirlangan maʼlumotlarni hujumchiga yuborish uchun {channel} bor.",
        "В нём есть {channel} для отправки украденных данных злоумышленнику.",
    ),
    "During the test it tried to connect to {host}.": (
        "Sinov paytida u {host} serveriga ulanishga urindi.",
        "Во время проверки оно пыталось подключиться к {host}.",
    ),
    # Plain-language explanation (services/ai/explain.py), 2026-12 wording.
    "The antivirus recognised it as a known harmful program ({name}).": (
        "Antivirus uni maʼlum zararli dastur sifatida aniqladi ({name}).",
        "Антивирус распознал его как известную вредоносную программу ({name}).",
    ),
    "This exact file is listed in an international database of harmful apps.": (
        "Aynan shu fayl xalqaro zararli ilovalar bazasida roʻyxatga olingan.",
        "Именно этот файл внесён в международную базу вредоносных приложений.",
    ),
    "The app file was deliberately damaged so that antivirus and checking programs cannot read it.": (
        "Ilova fayli antivirus va tekshiruv dasturlari oʻqiy olmasligi uchun ataylab buzilgan.",
        "Файл приложения намеренно повреждён, чтобы антивирусы и программы проверки не могли его прочитать.",
    ),
    "Our AI model found that the app's code is very similar to known harmful apps.": (
        "Sunʼiy intellekt modelimiz ilova kodi maʼlum zararli ilovalarga juda oʻxshashligini aniqladi.",
        "Наша модель ИИ определила, что код приложения очень похож на известные вредоносные приложения.",
    ),
    "It can take control of your phone: see everything on the screen and press buttons for you. Thieves use this to move money out of bank accounts.": (
        "Telefoningizni boshqara oladi: ekrandagi hamma narsani koʻradi va siz oʻrningizga tugmalarni bosadi. Firibgarlar bundan bank hisobidagi pulni oʻtkazib olish uchun foydalanadi.",
        "Оно может управлять вашим телефоном: видеть всё на экране и нажимать кнопки за вас. Мошенники используют это, чтобы выводить деньги с банковского счёта.",
    ),
    "It can also access {things}.": (
        "Shuningdek, u quyidagilarga kira oladi: {things}.",
        "Также оно может получить доступ к следующему: {things}.",
    ),
    "your contacts": ("kontaktlar", "ваши контакты"),
    "your call history": ("qoʻngʻiroqlar tarixi", "история звонков"),
    "the microphone": ("mikrofon", "микрофон"),
    "the camera": ("kamera", "камера"),
    "your location": ("joylashuv maʼlumoti", "ваше местоположение"),
    "During our test it encrypted and deleted files, as ransom programs do.": (
        "Sinovimiz paytida u toʻlov talab qiluvchi dasturlar kabi fayllarni shifrlab, oʻchirib tashladi.",
        "Во время нашей проверки оно зашифровало и удалило файлы, как это делают программы-вымогатели.",
    ),
    "It contains the address of a server used by the attackers: {host}.": (
        "Unda hujumchilar foydalanadigan server manzili bor: {host}.",
        "В нём есть адрес сервера, которым пользуются злоумышленники: {host}.",
    ),
    "It contains a hidden {service} channel that can send stolen data to the attacker.": (
        "Unda oʻgʻirlangan maʼlumotlarni hujumchiga yuborishi mumkin boʻlgan yashirin {service} kanali bor.",
        "В нём есть скрытый канал {service}, через который украденные данные могут уходить злоумышленнику.",
    ),
    "During our test it tried to connect to {host} on the internet.": (
        "Sinovimiz paytida u internetdagi {host} manziliga ulanishga urindi.",
        "Во время нашей проверки оно пыталось подключиться к {host} в интернете.",
    ),
    "The antivirus did not recognise it as a known harmful program.": (
        "Antivirus uni maʼlum zararli dastur sifatida aniqlamadi.",
        "Антивирус не распознал его как известную вредоносную программу.",
    ),
    "It does not ask for access to your SMS messages, contacts, call history or microphone.": (
        "SMS xabarlaringiz, kontaktlaringiz, qoʻngʻiroqlar tarixi yoki mikrofonga ruxsat soʻramaydi.",
        "Оно не запрашивает доступ к вашим SMS, контактам, истории звонков или микрофону.",
    ),
    "We ran it on a separate test phone for {minutes} min and it did not damage or delete files there.": (
        "Biz uni alohida sinov telefonida {minutes} daqiqa ishga tushirdik, u yerda fayllarni buzmadi va oʻchirmadi.",
        "Мы запускали его на отдельном тестовом телефоне {minutes} мин, и оно не повредило и не удалило там файлы.",
    ),
    "Some of our checks could not be finished, so this result is less certain.": (
        "Tekshiruvlarimizning bir qismi yakunlanmadi, shuning uchun bu natija toʻliq aniq emas.",
        "Часть наших проверок не завершилась, поэтому этот результат менее надёжен.",
    ),
    "Why it is dangerous": ("Nima uchun xavfli", "Почему это опасно"),
    "What we found": ("Nimalar topildi", "Что мы нашли"),
    "What we checked": ("Nimalar tekshirildi", "Что мы проверили"),
    "What this means": ("Bu nimani anglatadi", "Что это значит"),
    "Delete the file and do not open it. If you already installed it, uninstall the app and change the passwords you used on this phone.": (
        "Faylni oʻchiring va uni ochmang. Agar allaqachon oʻrnatgan boʻlsangiz, ilovani oʻchiring va shu telefonda ishlatgan parollaringizni almashtiring.",
        "Удалите файл и не открывайте его. Если вы уже установили приложение, удалите его и смените пароли, которые использовали на этом телефоне.",
    ),
    "Together, this is how ransom programs work: they lock or destroy your files and then demand money.": (
        "Bularning barchasi toʻlov talab qiluvchi dasturlarga xos: ular fayllaringizni qulflaydi yoki yoʻq qiladi, keyin pul talab qiladi.",
        "Всё вместе — так работают программы-вымогатели: они блокируют или уничтожают ваши файлы, а затем требуют деньги.",
    ),
    "Together, this is how apps that steal money from bank cards work: they get your bank codes and passwords and use them without you knowing.": (
        "Bularning barchasi bank kartasidan pul oʻgʻirlaydigan ilovalarga xos: ular bank kodlari va parollaringizni olib, sizdan bexabar ishlatadi.",
        "Всё вместе — так работают приложения, которые крадут деньги с банковских карт: они получают ваши банковские коды и пароли и используют их без вашего ведома.",
    ),
    "Together, this means a stranger could control your phone remotely, including your banking apps.": (
        "Bu begona shaxs telefoningizni, jumladan bank ilovalaringizni masofadan boshqarishi mumkinligini anglatadi.",
        "Это значит, что посторонний человек может удалённо управлять вашим телефоном, включая банковские приложения.",
    ),
    "Together, this is how spy apps work: they collect your personal data and send it to someone else.": (
        "Bularning barchasi josuslik ilovalariga xos: ular shaxsiy maʼlumotlaringizni yigʻib, boshqa shaxsga yuboradi.",
        "Всё вместе — так работают шпионские приложения: они собирают ваши личные данные и отправляют их другому человеку.",
    ),
    "Together, this means the app is prepared to send information from your phone to the people who made it.": (
        "Bu ilova telefoningizdagi maʼlumotlarni uni yaratgan shaxslarga yuborishga tayyorlanganini anglatadi.",
        "Это значит, что приложение подготовлено к отправке информации с вашего телефона тем, кто его создал.",
    ),
    "Apps like this can secretly send paid SMS messages and take money from your phone balance.": (
        "Bunday ilovalar yashirincha pullik SMS yuborib, telefon balansingizdagi pulni yechib olishi mumkin.",
        "Такие приложения могут тайно отправлять платные SMS и списывать деньги с баланса телефона.",
    ),
    "Apps like this are often used to quietly install other harmful apps on the phone.": (
        "Bunday ilovalar koʻpincha telefonga boshqa zararli ilovalarni bildirmasdan oʻrnatish uchun ishlatiladi.",
        "Такие приложения часто используют, чтобы незаметно устанавливать на телефон другие вредоносные приложения.",
    ),
    "This means the app is already known to security specialists as a harmful program.": (
        "Bu ilova xavfsizlik mutaxassislariga zararli dastur sifatida allaqachon maʼlum ekanini anglatadi.",
        "Это значит, что приложение уже известно специалистам по безопасности как вредоносная программа.",
    ),
    "An honest app has no reason to hide what it is, so this is a strong warning sign.": (
        "Halol ilovaning oʻzini yashirishiga sabab yoʻq, shuning uchun bu jiddiy ogohlantiruvchi belgi.",
        "Честному приложению незачем скрывать, что оно собой представляет, поэтому это серьёзный тревожный признак.",
    ),
    "Technical details for specialists": (
        "Mutaxassislar uchun texnik tafsilotlar",
        "Технические подробности для специалистов",
    ),
    "Still install apps only from trusted sources, and do not allow access to your SMS, contacts or screen unless the app really needs it.": (
        "Baribir ilovalarni faqat ishonchli manbalardan oʻrnating va ilovaga haqiqatan kerak boʻlmasa, SMS, kontaktlar yoki ekranga ruxsat bermang.",
        "Всё равно устанавливайте приложения только из надёжных источников и не давайте доступ к SMS, контактам или экрану, если приложению это действительно не нужно.",
    ),
    "The antivirus recognised it as a known harmful program.": (
        "Antivirus uni maʼlum zararli dastur sifatida aniqladi.",
        "Антивирус распознал его как известную вредоносную программу.",
    ),
    "It can access {things}.": (
        "Quyidagilardan foydalana oladi: {things}.",
        "Оно может получить доступ к следующему: {things}.",
    ),
    "It contains a screen that demands payment to unlock the phone, together with code that encrypts and deletes files.": (
        "Unda telefonni qulfdan chiqarish uchun toʻlov talab qiladigan ekran va fayllarni shifrlab oʻchiradigan kod bor.",
        "В нём есть экран с требованием оплаты за разблокировку телефона, а также код, который шифрует и удаляет файлы.",
    ),
    "It shows a page that threatens you and demands money, and it can collect your personal data.": (
        "Sizga tahdid qilib, pul talab qiladigan sahifa ochadi va shaxsiy maʼlumotlaringizni yigʻa oladi.",
        "Оно показывает страницу с угрозами и требованием денег и может собирать ваши личные данные.",
    ),
    "A stranger can send it an SMS that makes it change your phone's password and lock the screen.": (
        "Begona shaxs unga SMS yuborib, telefoningiz parolini almashtirishi va ekranni qulflashi mumkin.",
        "Посторонний человек может отправить ему SMS, после которого оно сменит пароль телефона и заблокирует экран.",
    ),
    "It can collect your passwords and the text you copy, and send them to the internet.": (
        "Parollaringizni va siz nusxa olgan matnni yigʻib, internetga yubora oladi.",
        "Оно может собирать ваши пароли и скопированный вами текст и отправлять их в интернет.",
    ),
    "It hides another app inside itself, and that hidden app also looks harmful.": (
        "Ichida boshqa ilovani yashirgan va bu yashirin ilova ham zararli koʻrinadi.",
        "Оно прячет внутри себя другое приложение, и это скрытое приложение тоже выглядит вредоносным.",
    ),
    "It can work secretly in the background: read your messages, record sound, send SMS and connect to the internet.": (
        "Fonda yashirincha ishlay oladi: xabarlaringizni oʻqiydi, ovoz yozadi, SMS yuboradi va internetga ulanadi.",
        "Оно может тайно работать в фоне: читать ваши сообщения, записывать звук, отправлять SMS и выходить в интернет.",
    ),
    "It can collect your personal data in the background and hide parts of itself from you.": (
        "Fonda shaxsiy maʼlumotlaringizni yigʻa oladi va oʻzining bir qismini sizdan yashiradi.",
        "Оно может собирать ваши личные данные в фоне и скрывать от вас свои части.",
    ),
    "It can secretly press on advertisements for you and hide itself.": (
        "Siz oʻrningizga reklamalarni yashirincha bosishi va oʻzini yashirishi mumkin.",
        "Оно может тайно нажимать на рекламу за вас и скрывать себя.",
    ),
    "It hides part of its code and unpacks it only when it runs, a trick harmful apps use to avoid checks.": (
        "Kodining bir qismini yashiradi va faqat ishga tushganda ochadi. Zararli ilovalar tekshiruvdan qochish uchun shu usuldan foydalanadi.",
        "Оно прячет часть своего кода и распаковывает её только при запуске — так вредоносные приложения уходят от проверок.",
    ),
    "It contains a script that downloads and runs code from the internet.": (
        "Unda internetdan kod yuklab olib, uni ishga tushiradigan skript bor.",
        "В нём есть скрипт, который скачивает из интернета код и запускает его.",
    ),
    "It contains hidden script code that unpacks itself and runs.": (
        "Unda oʻzini ochib, ishga tushiradigan yashirin skript kodi bor.",
        "В нём есть скрытый код скрипта, который сам распаковывается и запускается.",
    ),
    "Our checks found code that works the way harmful apps do.": (
        "Tekshiruvlarimiz zararli ilovalar kabi ishlaydigan kodni topdi.",
        "Наши проверки нашли код, который работает так же, как вредоносные приложения.",
    ),
    "Honest apps rarely hide their code like this, so this is a serious warning sign.": (
        "Halol ilovalar kodini bunday yashirmaydi, shuning uchun bu jiddiy ogohlantiruvchi belgi.",
        "Честные приложения редко так прячут свой код, поэтому это серьёзный тревожный признак.",
    ),
    "Harmful apps use the same abilities, but some honest apps need them too. Check who made this app before you install it.": (
        "Zararli ilovalar ham xuddi shu imkoniyatlardan foydalanadi, lekin ayrim halol ilovalarga ham ular kerak. Oʻrnatishdan oldin bu ilovani kim yaratganini tekshiring.",
        "Вредоносные приложения используют те же возможности, но некоторым честным приложениям они тоже нужны. Перед установкой проверьте, кто создал это приложение.",
    ),
    "Our AI model chose the most important facts from the checks; every sentence is based on what the checks found.": (
        "Sunʼiy intellekt modelimiz tekshiruv natijalaridan eng muhim faktlarni tanladi; har bir gap tekshiruvlarda topilgan maʼlumotga asoslangan.",
        "Наша модель ИИ выбрала самые важные факты из результатов проверок; каждое предложение основано на том, что нашли проверки.",
    ),
    "Do not install this file on the phone you use every day based on this check alone.": (
        "Faqat shu tekshiruvga tayanib, bu faylni har kuni ishlatadigan telefoningizga oʻrnatmang.",
        "Не устанавливайте этот файл на телефон, которым пользуетесь каждый день, опираясь только на эту проверку.",
    ),
    "File deleted. To re-check it, upload it again.": (
        "Fayl oʻchirilgan. Qayta tekshirish uchun uni qayta yuklang.",
        "Файл удалён. Чтобы проверить его снова, загрузите его ещё раз.",
    ),
    "Mobile techniques": ("Mobil texnikalar", "Мобильные техники"),
    "Technique": ("Texnika", "Техника"),
    "Tactic": ("Taktika", "Тактика"),
    "Basis": ("Asos", "Основание"),
    "Seen in the test run": ("Sinov ishga tushirishida koʻrildi", "Замечено при тестовом запуске"),
    "Found in the code": ("Kodda topildi", "Найдено в коде"),
    "Permission requested": ("Ruxsat soʻralgan", "Запрошено разрешение"),
    "No finding of this file maps to a MITRE ATT&CK technique.": (
        "Bu faylning hech bir topilmasi MITRE ATT&CK texnikasiga mos kelmadi.",
        "Ни одна находка по этому файлу не соответствует технике MITRE ATT&CK.",
    ),
    "Techniques are mapped by fixed rules from our findings, not chosen by the AI. Permission-based techniques show what the app is able to do, not what it did.": (
        "Texnikalar topilmalarimizdan qatʼiy qoidalar asosida aniqlanadi, ularni AI tanlamaydi. Ruxsatga asoslangan texnikalar ilova nima qila olishini koʻrsatadi, nima qilganini emas.",
        "Техники сопоставляются с нашими находками по фиксированным правилам, ИИ их не выбирает. Техники на основе разрешений показывают, что приложение может сделать, а не что оно сделало.",
    ),
    "File name disguised as a document or picture": (
        "Fayl nomi hujjat yoki rasm sifatida niqoblangan",
        "Имя файла замаскировано под документ или картинку",
    ),
    "Embedded secret": ("Ichiga joylangan maxfiy kalit", "Встроенный секрет"),
    "Please send an Android app file (.apk, .apks, .xapk or .apkm).": (
        "Iltimos, Android ilova faylini yuboring (.apk, .apks, .xapk yoki .apkm).",
        "Пожалуйста, отправьте файл Android-приложения (.apk, .apks, .xapk или .apkm).",
    ),
    "The file is larger than {n} MB. Telegram does not let bots download bigger files.": (
        "Fayl {n} MB dan katta. Telegram botlarga bundan katta fayllarni yuklab olishga ruxsat bermaydi.",
        "Файл больше {n} МБ. Telegram не позволяет ботам скачивать файлы большего размера.",
    ),
    "This file was already checked. Here is the result.": (
        "Bu fayl avval tekshirilgan. Mana natija.",
        "Этот файл уже проверялся. Вот результат.",
    ),
    "Your previous file is still being checked. Please send the next one after you get its result.": (
        "Oldingi faylingiz hali tekshirilmoqda. Keyingisini uning natijasini olganingizdan soʻng yuboring.",
        "Ваш предыдущий файл ещё проверяется. Отправьте следующий, когда получите его результат.",
    ),
    "You have reached today's limit of {n} new files. Please try again tomorrow. Files that were already checked are answered without limit.": (
        "Siz bugungi {n} ta yangi fayl chegarasiga yetdingiz. Iltimos, ertaga qayta urinib koʻring. Avval tekshirilgan fayllarga cheklovsiz javob beriladi.",
        "Вы достигли сегодняшнего лимита в {n} новых файлов. Попробуйте снова завтра. На уже проверенные файлы ответ даётся без ограничений.",
    ),
    "The service is busy right now. Please try again in a few minutes.": (
        "Hozir xizmat band. Iltimos, bir necha daqiqadan soʻng qayta urinib koʻring.",
        "Сейчас сервис занят. Попробуйте снова через несколько минут.",
    ),
    "I could not download this file from Telegram. Please send it again.": (
        "Bu faylni Telegramdan yuklab ololmadim. Iltimos, uni qayta yuboring.",
        "Не удалось скачать этот файл из Telegram. Пожалуйста, отправьте его ещё раз.",
    ),
    "This file is not an Android app, so I cannot check it.": (
        "Bu fayl Android ilova emas, shuning uchun uni tekshira olmayman.",
        "Этот файл не является Android-приложением, поэтому я не могу его проверить.",
    ),
    "File received: <b>{name}</b>. I am checking it now; this usually takes 5–10 minutes. I will send the result here.": (
        "Fayl qabul qilindi: <b>{name}</b>. Hozir tekshiryapman, bu odatda 5–10 daqiqa davom etadi. Natijani shu yerga yuboraman.",
        "Файл получен: <b>{name}</b>. Проверяю его сейчас, обычно это занимает 5–10 минут. Результат пришлю сюда.",
    ),
    "Files ahead of yours: {n}.": (
        "Sizdan oldingi navbatda: {n} ta fayl.",
        "Файлов в очереди перед вашим: {n}.",
    ),
    "Sorry, the check of <b>{name}</b> could not be completed. Please send the file again later.": (
        "Kechirasiz, <b>{name}</b> tekshiruvini yakunlab boʻlmadi. Iltimos, faylni keyinroq qayta yuboring.",
        "К сожалению, проверку <b>{name}</b> не удалось завершить. Пожалуйста, отправьте файл позже ещё раз.",
    ),
    "Full report (for specialists)": (
        "Toʻliq hisobot (mutaxassislar uchun)",
        "Полный отчёт (для специалистов)",
    ),
    "Risk score": ("Xavf balli", "Оценка риска"),
    "Done.": ("Bajarildi.", "Готово."),
    "Send me an Android app file (.apk) and I will check whether it is dangerous. I answer in simple words; a full PDF report is one tap away. A check usually takes 5–10 minutes. You can also forward a file from another chat.": (
        "Menga Android ilova faylini (.apk) yuboring, men uning xavfli yoki xavfsizligini tekshiraman. Javobni oddiy tilda beraman; toʻliq PDF hisobotni bitta tugma bilan olasiz. Tekshiruv odatda 5–10 daqiqa davom etadi. Faylni boshqa chatdan forward qilishingiz ham mumkin.",
        "Отправьте мне файл Android-приложения (.apk), и я проверю, опасен ли он. Я отвечу простыми словами, а полный PDF-отчёт можно получить одной кнопкой. Проверка обычно занимает 5–10 минут. Можно также переслать файл из другого чата.",
    ),
    "Change language": ("Tilni oʻzgartirish", "Сменить язык"),
    "More details": ("Batafsil", "Подробнее"),
    "Hide details": ("Qisqacha", "Скрыть подробности"),
    "Cancel check": ("Tekshiruvni bekor qilish", "Отменить проверку"),
    "Yes, cancel": ("Ha, bekor qilish", "Да, отменить"),
    "Keep checking": ("Davom ettirish", "Продолжить"),
    "Check of <b>{name}</b> was cancelled.": (
        "<b>{name}</b> tekshiruvi bekor qilindi.",
        "Проверка <b>{name}</b> отменена.",
    ),
    "Details": ("Tafsilotlar", "Подробности"),
    "Package": ("Paket", "Пакет"),
    "No signature match": ("Imzo mosligi yoʻq", "Совпадений сигнатур нет"),
    "Public malware catalog": ("Ochiq zararli dasturlar katalogi", "Открытый каталог вредоносных программ"),
    "Listed": ("Roʻyxatda bor", "Есть в списке"),
    "Not listed": ("Roʻyxatda yoʻq", "Нет в списке"),
    "Code model": ("Kod modeli", "Модель кода"),
    "Flagged": ("Xavfli deb belgilandi", "Отмечено как опасное"),
    "Not flagged": ("Belgilanmadi", "Не отмечено"),
    "Sensitive permissions": ("Muhim ruxsatlar", "Важные разрешения"),
    "Suspicious patterns": ("Shubhali belgilar", "Подозрительные признаки"),
    "Network addresses": ("Tarmoq manzillari", "Сетевые адреса"),
    "and {n} more": ("va yana {n} ta", "и ещё {n}"),
    "I will send the result here when it is ready.": (
        "Natija tayyor boʻlgach, shu yerga yuboraman.",
        "Пришлю результат сюда, когда он будет готов.",
    ),
    "{n} min": ("{n} daq", "{n} мин"),
    "PDF report": ("PDF hisobot", "PDF-отчёт"),
    "Preparing the PDF…": ("PDF tayyorlanmoqda…", "Готовлю PDF…"),
    "The PDF could not be created. Please try again later.": (
        "PDF yaratib boʻlmadi. Keyinroq qayta urinib koʻring.",
        "Не удалось создать PDF. Попробуйте позже.",
    ),
    "This report is no longer available. Please send the file again.": (
        "Bu hisobot endi mavjud emas. Faylni qayta yuboring.",
        "Этот отчёт больше недоступен. Отправьте файл ещё раз.",
    ),
    "Too many messages. You are paused for {time}.": (
        "Xabarlar juda koʻp. Siz {time}ga toʻxtatildingiz.",
        "Слишком много сообщений. Вы приостановлены на {time}.",
    ),
    "Too many files that are not Android apps. You are paused for {time}.": (
        "Android ilova boʻlmagan fayllar juda koʻp yuborildi. Siz {time}ga toʻxtatildingiz.",
        "Слишком много файлов, которые не являются Android-приложениями. Вы приостановлены на {time}.",
    ),
    "Too many files sent while waiting. You are paused for {time}.": (
        "Kutish vaqtida juda koʻp fayl yuborildi. Siz {time}ga toʻxtatildingiz.",
        "Слишком много файлов отправлено во время ожидания. Вы приостановлены на {time}.",
    ),
    "1 hour": ("1 soat", "1 час"),
    "6 hours": ("6 soat", "6 часов"),
    "24 hours": ("24 soat", "24 часа"),
    "7 days": ("7 kun", "7 дней"),
    "Why": ("Nima uchun", "Почему"),
    "What to do": ("Nima qilish kerak", "Что делать"),
    "Technical details of the AI review": (
        "AI tahlilining texnik tafsilotlari",
        "Технические подробности анализа ИИ",
    ),
    # Verdicts and risk levels
    "Malicious — do not install": ("Zararli — oʻrnatmang", "Вредоносное — не устанавливайте"),
    "Suspicious — needs review": ("Shubhali — tekshirish kerak", "Подозрительное — требует проверки"),
    "Not enough evidence": ("Dalillar yetarli emas", "Недостаточно данных"),
    "No threats found (not a safety guarantee)": (
        "Tahdid topilmadi (xavfsizlik kafolati emas)",
        "Угроз не найдено (это не гарантия безопасности)",
    ),
    "High risk": ("Yuqori xavf", "Высокий риск"),
    "Elevated risk": ("Oshgan xavf", "Повышенный риск"),
    "Low risk": ("Past xavf", "Низкий риск"),
    "Uncertain risk": ("Xavf aniqlanmagan", "Риск не определён"),
    "Not assessed risk": ("Xavf baholanmagan", "Риск не оценён"),
    "Risk not assessed": ("Xavf baholanmagan", "Риск не оценён"),
    "VERDICT": ("XULOSA", "ВЕРДИКТ"),
    "Verdict": ("Xulosa", "Вердикт"),
    "Heuristic risk score": ("Evristik xavf balli", "Эвристическая оценка риска"),
    "High-risk signals detected": ("Yuqori xavf belgilari aniqlandi", "Обнаружены признаки высокого риска"),
    "Few risk signals detected": ("Xavf belgilari kam", "Признаков риска мало"),
    "This file needs closer review": (
        "Bu fayl chuqurroq tekshirilishi kerak",
        "Этот файл требует тщательной проверки",
    ),
    "Assessment has coverage gaps": (
        "Baholashda qamrov kamchiliklari bor",
        "В оценке есть пробелы в покрытии",
    ),
    "Assessment incomplete": ("Baholash tugallanmagan", "Оценка не завершена"),
    "Checking your file…": ("Fayl tekshirilmoqda…", "Проверяем файл…"),
    "Current risk signals:": ("Joriy xavf belgilari:", "Текущие сигналы риска:"),
    "How to read this result": ("Natijani qanday tushunish kerak", "Как читать этот результат"),
    "This score is deterministic triage, not a probability. No detection does not establish safety.": (
        "Bu ball deterministik saralash natijasi, ehtimollik emas. Aniqlanmaganlik xavfsizlikni anglatmaydi.",
        "Этот балл — детерминированная сортировка, а не вероятность. Отсутствие обнаружений не означает безопасность.",
    ),
    "Static": ("Statik", "Статический"),
    "runtime-confirmed": ("ish vaqtida tasdiqlangan", "подтверждено во время выполнения"),
    " (capped at 100)": (" (100 bilan cheklangan)", " (ограничено 100)"),
    # Navigation, tabs, tiles
    "Dashboard": ("Boshqaruv paneli", "Панель"),
    "Library": ("Kutubxona", "Библиотека"),
    "Indicators": ("Indikatorlar", "Индикаторы"),
    "Settings": ("Sozlamalar", "Настройки"),
    "Main navigation": ("Asosiy navigatsiya", "Основная навигация"),
    "Skip to content": ("Asosiy mazmunga oʻtish", "Перейти к содержимому"),
    "Workspace": ("Ish maydoni", "Рабочее пространство"),
    "WORKSPACE": ("ISH MAYDONI", "РАБОЧЕЕ ПРОСТРАНСТВО"),
    "LIBRARY": ("KUTUBXONA", "БИБЛИОТЕКА"),
    "INDICATORS": ("INDIKATORLAR", "ИНДИКАТОРЫ"),
    "Assessment": ("Baholash", "Оценка"),
    "Assessment details": ("Baholash tafsilotlari", "Детали оценки"),
    "Overview": ("Umumiy koʻrinish", "Обзор"),
    "Android": ("Android", "Android"),
    "Antivirus": ("Antivirus", "Антивирус"),
    "Independent checks": ("Mustaqil tekshiruvlar", "Независимые проверки"),
    "Metadata": ("Metamaʼlumotlar", "Метаданные"),
    "Strings": ("Satrlar", "Строки"),
    "IOCs": ("IOC", "IOC"),
    "YARA": ("YARA", "YARA"),
    "AI Investigation": ("AI tekshiruvi", "Расследование ИИ"),
    "Threat Intelligence": ("Tahdidlar boʻyicha maʼlumotlar", "Разведка угроз"),
    "Dynamic Behavior": ("Dinamik xatti-harakat", "Динамическое поведение"),
    "Relations": ("Bogʻliqliklar", "Связи"),
    "Notes": ("Qaydlar", "Заметки"),
    "Reports": ("Hisobotlar", "Отчёты"),
    "History": ("Tarix", "История"),
    "APKs uploaded": ("Yuklangan APKlar", "Загружено APK"),
    "Analysis runs": ("Tahlillar soni", "Запусков анализа"),
    "Flagged for review": ("Tekshirish uchun belgilangan", "Отмечено для проверки"),
    "Stored APK data": ("Saqlangan APK hajmi", "Объём хранимых APK"),
    # Theme and language
    "System": ("Tizim", "Системная"),
    "Light": ("Yorugʻ", "Светлая"),
    "Dark": ("Qorongʻi", "Тёмная"),
    "Theme": ("Mavzu", "Тема"),
    "Switch to": ("Almashtirish:", "Переключить на"),
    "Interface language": ("Interfeys tili", "Язык интерфейса"),
    # Authentication
    "ANDROID APK ANALYSIS": ("ANDROID APK TAHLILI", "АНАЛИЗ ANDROID APK"),
    "Sign in to DroidLens": ("DroidLens tizimiga kirish", "Вход в DroidLens"),
    "Create an account": ("Hisob yaratish", "Создать аккаунт"),
    "Static code analysis, an isolated Android VM and a local AI review for Android APK files.": (
        "Android APK fayllari uchun statik kod tahlili, izolyatsiyalangan Android VM va mahalliy AI tekshiruvi.",
        "Статический анализ кода, изолированная Android VM и локальная проверка ИИ для файлов Android APK.",
    ),
    "Email": ("Elektron pochta", "Электронная почта"),
    "Confirm password": ("Parolni tasdiqlang", "Подтвердите пароль"),
    "Repeat the password": ("Parolni qayta kiriting", "Повторите пароль"),
    "Passwords match": ("Parollar mos keladi", "Пароли совпадают"),
    "Passwords do not match": ("Parollar mos kelmaydi", "Пароли не совпадают"),
    "Show password": ("Parolni koʻrsatish", "Показать пароль"),
    "Hide password": ("Parolni yashirish", "Скрыть пароль"),
    "Too short": ("Juda qisqa", "Слишком короткий"),
    "Weak": ("Zaif", "Слабый"),
    "Fair": ("Oʻrtacha", "Средний"),
    "Good": ("Yaxshi", "Хороший"),
    "Strong": ("Kuchli", "Надёжный"),
    "At least 8 characters": ("Kamida 8 ta belgi", "Не менее 8 символов"),
    "Password": ("Parol", "Пароль"),
    "At least 12 characters": ("Kamida 12 ta belgi", "Не менее 12 символов"),
    "Sign in": ("Kirish", "Войти"),
    "Connecting…": ("Ulanmoqda…", "Подключение…"),
    "Already registered? Sign in": ("Roʻyxatdan oʻtganmisiz? Kirish", "Уже зарегистрированы? Войти"),
    "New here? Create an account": ("Yangimisiz? Hisob yarating", "Впервые здесь? Создайте аккаунт"),
    "Uploaded APKs are stored privately and only run inside the isolated VM.": (
        "Yuklangan APKlar maxfiy saqlanadi va faqat izolyatsiyalangan VM ichida ishga tushiriladi.",
        "Загруженные APK хранятся конфиденциально и запускаются только внутри изолированной VM.",
    ),
    "Static · Runtime · AI": ("Statik · Ish vaqti · AI", "Статика · Выполнение · ИИ"),
    "HOW IT WORKS": ("QANDAY ISHLAYDI", "КАК ЭТО РАБОТАЕТ"),
    "From APK to report": ("APK dan hisobotgacha", "От APK до отчёта"),
    "Each finding in the assessment links to the stored evidence behind it. A low score never means the app is safe.": (
        "Baholashdagi har bir topilma uni tasdiqlovchi saqlangan dalilga bogʻlangan. Past ball ilova xavfsiz degani emas.",
        "Каждая находка в оценке связана с сохранённым доказательством. Низкий балл никогда не означает, что приложение безопасно.",
    ),
    "1 · Upload": ("1 · Yuklash", "1 · Загрузка"),
    "2 · Static + VM analysis": ("2 · Statik + VM tahlili", "2 · Статика + анализ в VM"),
    "3 · Report": ("3 · Hisobot", "3 · Отчёт"),
    "Log out": ("Chiqish", "Выйти"),
    "Private workspace": ("Shaxsiy ish maydoni", "Личное пространство"),
    "APKs stored privately": ("APKlar maxfiy saqlanadi", "APK хранятся конфиденциально"),
    "APK ANALYSIS": ("APK TAHLILI", "АНАЛИЗ APK"),
    # Dashboard and upload
    "Analyze an APK": ("APKni tahlil qilish", "Анализ APK"),
    "Uploading APK": ("APK yuklanmoqda", "Загрузка APK"),
    "Upload APK": ("APK yuklash", "Загрузить APK"),
    "Static analysis, the isolated VM run, the AI review and the PDF report start automatically after upload.": (
        "Yuklangandan soʻng statik tahlil, izolyatsiyalangan VMda ishga tushirish, AI tekshiruvi va PDF hisobot avtomatik boshlanadi.",
        "После загрузки автоматически запускаются статический анализ, запуск в изолированной VM, проверка ИИ и PDF-отчёт.",
    ),
    ".apk, .apks, .apkm, .xapk · up to 128 MB": (
        ".apk, .apks, .apkm, .xapk · 128 MB gacha",
        ".apk, .apks, .apkm, .xapk · до 128 МБ",
    ),
    "Upload progress": ("Yuklash jarayoni", "Ход загрузки"),
    "Upload samples": ("Namunalarni yuklash", "Загрузить образцы"),
    "New analysis": ("Yangi tahlil", "Новый анализ"),
    "Code": ("Kod", "Код"),
    "Behavior": ("Xatti-harakat", "Поведение"),
    "AI review": ("AI tekshiruvi", "Проверка ИИ"),
    "Recent activity": ("Soʻnggi faollik", "Последняя активность"),
    "Most recent uploads.": ("Eng soʻnggi yuklanganlar.", "Последние загрузки."),
    "View all": ("Barchasini koʻrish", "Показать все"),
    "Android malware analysis": ("Android zararli dasturlar tahlili", "Анализ вредоносных программ Android"),
    "Application": ("Ilova", "Приложение"),
    "Size": ("Hajmi", "Размер"),
    "Submitted": ("Yuborilgan", "Отправлено"),
    "Select": ("Tanlash", "Выбрать"),
    "Open sample ↗": ("Namunani ochish ↗", "Открыть образец ↗"),
    # Library
    "Sample library": ("Namunalar kutubxonasi", "Библиотека образцов"),
    "APKs": ("ta APK", "APK"),
    "Search samples": ("Namunalarni qidirish", "Поиск образцов"),
    "Search filename, hash, or indicator…": (
        "Fayl nomi, xesh yoki indikator boʻyicha qidirish…",
        "Поиск по имени файла, хешу или индикатору…",
    ),
    "Verdict filter": ("Xulosa boʻyicha filtr", "Фильтр по вердикту"),
    "All verdicts": ("Barcha xulosalar", "Все вердикты"),
    "Filters & sorting": ("Filtrlar va saralash", "Фильтры и сортировка"),
    "Sort samples": ("Namunalarni saralash", "Сортировка образцов"),
    "Tag filter": ("Teg boʻyicha filtr", "Фильтр по тегу"),
    "Submitted after": ("Quyidagidan keyin yuborilgan", "Отправлено после"),
    "Submitted before": ("Quyidagidan oldin yuborilgan", "Отправлено до"),
    "selected": ("ta tanlandi", "выбрано"),
    "Select page": ("Sahifani tanlash", "Выбрать страницу"),
    "Clear selection": ("Tanlovni tozalash", "Сбросить выбор"),
    "Batch verdict": ("Ommaviy xulosa", "Групповой вердикт"),
    "Review selected": ("Tanlanganlarni belgilash", "Отметить выбранные"),
    "Previous": ("Oldingi", "Назад"),
    "Next": ("Keyingi", "Далее"),
    "newest": ("eng yangi", "сначала новые"),
    "oldest": ("eng eski", "сначала старые"),
    "name": ("nomi", "имя"),
    "size": ("hajmi", "размер"),
    "score": ("ball", "балл"),
    "Hash lookup": ("Xesh boʻyicha qidiruv", "Поиск по хешу"),
    "SHA-256, SHA-1 or MD5": ("SHA-256, SHA-1 yoki MD5", "SHA-256, SHA-1 или MD5"),
    "Look up hash": ("Xeshni tekshirish", "Проверить хеш"),
    "Share this hash with configured providers.": (
        "Bu xeshni sozlangan provayderlar bilan ulashish.",
        "Отправить этот хеш настроенным провайдерам.",
    ),
    "Known to provider": ("Provayderga maʼlum", "Известен провайдеру"),
    # Sample header / overview
    "← Back to library": ("← Kutubxonaga qaytish", "← Назад в библиотеку"),
    "APK ASSESSMENT": ("APK BAHOSI", "ОЦЕНКА APK"),
    "SHA-256": ("SHA-256", "SHA-256"),
    "Re-analyze": ("Qayta tahlil qilish", "Повторить анализ"),
    "Cancel analysis": ("Tahlilni bekor qilish", "Отменить анализ"),
    "Human reviewed": ("Inson tomonidan tekshirilgan", "Проверено человеком"),
    "Unreviewed": ("Tekshirilmagan", "Не проверено"),
    "Download PDF": ("PDF yuklab olish", "Скачать PDF"),
    "Report options": ("Hisobot sozlamalari", "Параметры отчёта"),
    "Report preparing…": ("Hisobot tayyorlanmoqda…", "Отчёт готовится…"),
    "More »": ("Batafsil »", "Подробнее »"),
    "Less detail": ("Qisqaroq", "Меньше деталей"),
    "APPLICATION": ("ILOVA", "ПРИЛОЖЕНИЕ"),
    "Security priority": ("Xavfsizlik ustuvorligi", "Приоритет безопасности"),
    "Security findings": ("Xavfsizlik topilmalari", "Находки безопасности"),
    "URL candidates": ("URL nomzodlari", "Кандидаты URL"),
    "DEX files": ("DEX fayllari", "DEX-файлы"),
    "Security findings & sources": ("Xavfsizlik topilmalari va manbalar", "Находки безопасности и источники"),
    "No configured Android security rule matched.": (
        "Sozlangan Android xavfsizlik qoidalaridan hech biri mos kelmadi.",
        "Ни одно настроенное правило безопасности Android не сработало.",
    ),
    "Security weaknesses are separate from malware risk. Extracted URLs are not confirmed C2.": (
        "Xavfsizlik zaifliklari zararli dastur xavfidan alohida. Ajratilgan URLlar tasdiqlangan C2 emas.",
        "Уязвимости безопасности отделены от риска вредоносности. Извлечённые URL не являются подтверждённым C2.",
    ),
    "View evidence ↗": ("Dalilni koʻrish ↗", "Показать доказательство ↗"),
    "EVIDENCE": ("DALILLAR", "ДОКАЗАТЕЛЬСТВА"),
    "Key findings": ("Asosiy topilmalar", "Ключевые находки"),
    "Findings appear as analysis completes.": (
        "Topilmalar tahlil tugashi bilan paydo boʻladi.",
        "Находки появятся по завершении анализа.",
    ),
    "Evidence ↗": ("Dalil ↗", "Доказательство ↗"),
    "Coverage gaps:": ("Qamrov kamchiliklari:", "Пробелы в покрытии:"),
    ". Missing checks do not count as clean results.": (
        ". Bajarilmagan tekshiruvlar toza natija hisoblanmaydi.",
        ". Невыполненные проверки не считаются чистым результатом.",
    ),
    "AUTOMATIC REVIEW": ("AVTOMATIK TEKSHIRUV", "АВТОМАТИЧЕСКАЯ ПРОВЕРКА"),
    "AI assessment": ("AI bahosi", "Оценка ИИ"),
    "AI review follows the analysis.": (
        "AI tekshiruvi tahlildan keyin boshlanadi.",
        "Проверка ИИ начнётся после анализа.",
    ),
    "Reviewing the evidence…": ("Dalillar koʻrib chiqilmoqda…", "Изучаем доказательства…"),
    "Read full assessment": ("Toʻliq bahoni oʻqish", "Читать полную оценку"),
    "Show less": ("Kamroq koʻrsatish", "Свернуть"),
    "Supporting evidence": ("Tasdiqlovchi dalil", "Подтверждающее доказательство"),
    "Assessment basis": ("Baholash asosi", "Основание оценки"),
    "The model could not support additional conclusions from the available evidence.": (
        "Model mavjud dalillar asosida qoʻshimcha xulosa chiqara olmadi.",
        "Модель не смогла обосновать дополнительные выводы на основе имеющихся данных.",
    ),
    "Reasoning & evidence": ("Mulohaza va dalillar", "Рассуждение и доказательства"),
    "Unresolved questions": ("Javobsiz savollar", "Открытые вопросы"),
    "Local AI assessment ·": ("Mahalliy AI bahosi ·", "Локальная оценка ИИ ·"),
    "· cited evidence": ("· manbali dalillar", "· со ссылками на доказательства"),
    "No automatic summary is stored for this analysis yet.": (
        "Bu tahlil uchun hali avtomatik xulosa saqlanmagan.",
        "Для этого анализа ещё нет автоматического заключения.",
    ),
    "Generate summary": ("Xulosa yaratish", "Создать заключение"),
    "Check coverage & engine status": ("Qamrov va dvigatellar holati", "Покрытие и состояние движков"),
    "local checks": ("ta mahalliy tekshiruv", "локальных проверок"),
    "Signatures at scan:": ("Tekshiruv paytidagi signaturalar:", "Сигнатуры на момент проверки:"),
    "not recorded": ("qayd etilmagan", "не записано"),
    "Local checks:": ("Mahalliy tekshiruvlar:", "Локальные проверки:"),
    "Reputation:": ("Reputatsiya:", "Репутация:"),
    "available on request": ("soʻrov boʻyicha mavjud", "доступно по запросу"),
    "setup required": ("sozlash talab qilinadi", "требуется настройка"),
    "checking setup": ("sozlama tekshirilmoqda", "проверка настройки"),
    "Dynamic analysis:": ("Dinamik tahlil:", "Динамический анализ:"),
    "automatic after upload": ("yuklangandan keyin avtomatik", "автоматически после загрузки"),
    "sandbox not connected": ("sandbox ulanmagan", "песочница не подключена"),
    "Close evidence": ("Dalilni yopish", "Закрыть доказательство"),
    "File analysis progress": ("Fayl tahlili jarayoni", "Ход анализа файла"),
    "Preparing analysis": ("Tahlilga tayyorlanmoqda", "Подготовка анализа"),
    # Analysis progress (services/analysis/briefing.py)
    "Identifying file": ("Fayl aniqlanmoqda", "Определение файла"),
    "Checking for malware": ("Zararli dasturga tekshirilmoqda", "Проверка на вредоносное ПО"),
    "Inspecting Android code": ("Android kodi tekshirilmoqda", "Проверка кода Android"),
    "Extracting text": ("Matnlar ajratib olinmoqda", "Извлечение текста"),
    "Checking indicators": ("Indikatorlar tekshirilmoqda", "Проверка индикаторов"),
    "Matching threat rules": ("Tahdid qoidalari bilan solishtirilmoqda", "Сверка с правилами угроз"),
    "Checking suspicious patterns": ("Shubhali belgilar tekshirilmoqda", "Проверка подозрительных признаков"),
    "Assessing risk": ("Xavf baholanmoqda", "Оценка риска"),
    "AI analysis": ("AI tahlili", "Анализ ИИ"),
    "Reviewing Android code and preparing your assessment": (
        "Android kodi koʻrib chiqilmoqda va baho tayyorlanmoqda",
        "Проверка кода Android и подготовка оценки",
    ),
    "Preparing report": ("Hisobot tayyorlanmoqda", "Подготовка отчёта"),
    "Building your PDF": ("PDF fayl yaratilmoqda", "Создание PDF"),
    "Complete": ("Yakunlandi", "Завершено"),
    "Not started": ("Boshlanmagan", "Не начато"),
    "Review findings and coverage below": (
        "Natijalar va qamrov quyida keltirilgan",
        "Результаты и охват приведены ниже",
    ),
    "Cancelled": ("Bekor qilindi", "Отменено"),
    "Analysis was cancelled": ("Tahlil bekor qilindi", "Анализ отменён"),
    "Android VM analysis": ("Android VM tahlili", "Анализ в Android VM"),
    "Preparing a fresh guest and observing runtime behavior": (
        "Yangi virtual qurilma tayyorlanmoqda va ilovaning ishlashi kuzatilmoqda",
        "Подготовка новой виртуальной машины и наблюдение за работой приложения",
    ),
    "{n} of {m} checks processed": (
        "{m} ta tekshiruvdan {n} tasi bajarildi",
        "Выполнено проверок: {n} из {m}",
    ),
    "Reading file status": ("Fayl holati oʻqilmoqda", "Чтение статуса файла"),
    "Analysis pipeline": ("Tahlil bosqichlari", "Этапы анализа"),
    "Analyst review": ("Tahlilchi bahosi", "Проверка аналитиком"),
    "Tags": ("Teglar", "Теги"),
    "Comma-separated tags": ("Vergul bilan ajratilgan teglar", "Теги через запятую"),
    "Reviewed verdict": ("Tekshirilgan xulosa", "Проверенный вердикт"),
    "Save review": ("Bahoni saqlash", "Сохранить проверку"),
    # Runtime
    "ISOLATED ANDROID VM": ("IZOLYATSIYALANGAN ANDROID VM", "ИЗОЛИРОВАННАЯ ANDROID VM"),
    "Runtime highlights": ("Ish vaqti natijalari", "Итоги выполнения"),
    "Running in a fresh": ("Yangi mehmon tizimida ishlamoqda:", "Выполняется в новой гостевой системе"),
    "guest with network disabled. Results appear here automatically.": (
        ", tarmoq oʻchirilgan. Natijalar shu yerda avtomatik paydo boʻladi.",
        "с отключённой сетью. Результаты появятся здесь автоматически.",
    ),
    "Runtime did not complete:": ("Ish vaqti tahlili yakunlanmadi:", "Динамический анализ не завершён:"),
    "no diagnostic recorded": ("diagnostika qayd etilmagan", "диагностика не записана"),
    ". This is missing coverage, not a clean result.": (
        ". Bu qamrov yetishmasligi, toza natija emas.",
        ". Это пробел в покрытии, а не чистый результат.",
    ),
    "s observed": ("s kuzatildi", "с наблюдения"),
    "· instrumentation": ("· instrumentatsiya", "· инструментирование"),
    "Full runtime evidence ›": ("Ish vaqtidagi barcha dalillar ›", "Все данные выполнения ›"),
    "Runtime coverage limits:": ("Ish vaqti qamrovi cheklovlari:", "Ограничения покрытия при выполнении:"),
    "ANDROID VM JOB": ("ANDROID VM VAZIFASI", "ЗАДАНИЕ ANDROID VM"),
    "Execution phases": ("Bajarilish bosqichlari", "Фазы выполнения"),
    "s · fresh boot": ("s · yangi ishga tushirish", "с · новая загрузка"),
    "Recovered payloads": ("Tiklangan yuklamalar", "Восстановленные полезные нагрузки"),
    "Kind": ("Turi", "Тип"),
    "DEX": ("DEX", "DEX"),
    "URL literals": ("URL qiymatlari", "URL-литералы"),
    "B": ("B", "Б"),
    "Yes": ("Ha", "Да"),
    "No": ("Yoʻq", "Нет"),
    "URLs observed at runtime": ("Ish vaqtida kuzatilgan URLlar", "URL, замеченные при выполнении"),
    "Constructed or decoded by the app. The guest has no internet; these were not contacted and are not attributed C2.": (
        "Ilova tomonidan yaratilgan yoki dekodlangan. Mehmon tizimda internet yoʻq; bu manzillarga murojaat qilinmagan va ular C2 deb belgilanmagan.",
        "Созданы или декодированы приложением. В гостевой системе нет интернета; к ним не обращались, и они не считаются C2.",
    ),
    "Synthetic file changes": ("Sinov fayllaridagi oʻzgarishlar", "Изменения тестовых файлов"),
    "Phase": ("Bosqich", "Фаза"),
    "Removed": ("Oʻchirilgan", "Удалено"),
    "Created": ("Yaratilgan", "Создано"),
    "Changed": ("Oʻzgartirilgan", "Изменено"),
    "Requests captured by the offline HTTP simulator": (
        "Oflayn HTTP simulyator ushlagan soʻrovlar",
        "Запросы, перехваченные офлайн-симулятором HTTP",
    ),
    "Method": ("Usul", "Метод"),
    "Target": ("Manzil", "Цель"),
    "Body": ("Tana", "Тело"),
    "Synthetic reply": ("Sintetik javob", "Синтетический ответ"),
    "Answered locally with empty JSON and never forwarded. A request shows what the app tried to contact; it does not confirm a live C2 server.": (
        "Mahalliy ravishda boʻsh JSON bilan javob berildi va hech qayerga uzatilmadi. Soʻrov ilova nimaga murojaat qilmoqchi boʻlganini koʻrsatadi; bu faol C2 serverni tasdiqlamaydi.",
        "Ответ дан локально пустым JSON и никуда не пересылался. Запрос показывает, куда приложение пыталось обратиться; это не подтверждает работающий C2-сервер.",
    ),
    "Timing interventions": ("Vaqt aralashuvlari", "Вмешательства во время"),
    "requested": ("soʻradi", "запросил"),
    ", shortened to": (", qisqartirildi:", ", сокращено до"),
    "Processes at end of run": ("Yakunda ishlayotgan jarayonlar", "Процессы в конце запуска"),
    "No surviving app process": ("Ilova jarayoni qolmagan", "Процесс приложения не сохранился"),
    "DNS requests": ("DNS soʻrovlari", "DNS-запросы"),
    "None": ("Yoʻq", "Нет"),
    "Limitations of this run (": ("Ushbu ishga tushirish cheklovlari (", "Ограничения этого запуска ("),
    "Android log timeline (": ("Android jurnali (", "Журнал Android ("),
    "events)": ("ta hodisa)", "событий)"),
    "Raw runtime record (JSON)": ("Ish vaqtining xom yozuvi (JSON)", "Исходная запись выполнения (JSON)"),
    # Dynamic / reputation connectors
    "Controlled dynamic analysis": ("Nazorat ostidagi dinamik tahlil", "Контролируемый динамический анализ"),
    "External reputation": ("Tashqi reputatsiya", "Внешняя репутация"),
    "Dynamic analysis": ("Dinamik tahlil", "Динамический анализ"),
    "is connected.": ("ulangan.", "подключён."),
    "needs setup": ("sozlashni talab qiladi", "требует настройки"),
    "I authorize": ("Ruxsat beraman:", "Я разрешаю"),
    "running this APK in the isolated Android VM": (
        "ushbu APKni izolyatsiyalangan Android VMda ishga tushirish",
        "запуск этого APK в изолированной Android VM",
    ),
    "querying the configured providers with this hash": (
        "ushbu xesh boʻyicha sozlangan provayderlardan soʻrash",
        "запрос этого хеша у настроенных провайдеров",
    ),
    "Run dynamic analysis": ("Dinamik tahlilni boshlash", "Запустить динамический анализ"),
    "Refresh reputation": ("Reputatsiyani yangilash", "Обновить репутацию"),
    "Submitting…": ("Yuborilmoqda…", "Отправка…"),
    "Provider": ("Provayder", "Провайдер"),
    "Result": ("Natija", "Результат"),
    "Important findings": ("Muhim topilmalar", "Важные находки"),
    "Checked": ("Tekshirilgan", "Проверено"),
    "Provider details": ("Provayder tafsilotlari", "Детали провайдера"),
    "No completed result; check provider configuration or quota.": (
        "Yakunlangan natija yoʻq; provayder sozlamalari yoki limitini tekshiring.",
        "Нет завершённого результата; проверьте настройки или лимит провайдера.",
    ),
    # Evidence views
    "Search evidence": ("Dalillarni qidirish", "Поиск по доказательствам"),
    "Filter evidence text…": ("Dalil matni boʻyicha filtr…", "Фильтр по тексту доказательств…"),
    "Match whole terms": ("Toʻliq soʻzlar boʻyicha", "Только целые слова"),
    "evidence records": ("ta dalil yozuvi", "записей доказательств"),
    "Loading evidence…": ("Dalillar yuklanmoqda…", "Загрузка доказательств…"),
    "Loading…": ("Yuklanmoqda…", "Загрузка…"),
    "Showing first 500 entries. JSON report contains the recorded output.": (
        "Dastlabki 500 ta yozuv koʻrsatilmoqda. Toʻliq natija JSON hisobotida.",
        "Показаны первые 500 записей. Полные данные — в JSON-отчёте.",
    ),
    "Type": ("Turi", "Тип"),
    "Value": ("Qiymat", "Значение"),
    "Provenance": ("Kelib chiqishi", "Происхождение"),
    "Sample": ("Namuna", "Образец"),
    # AI investigation
    "AI INVESTIGATION": ("AI TEKSHIRUVI", "РАССЛЕДОВАНИЕ ИИ"),
    "Ask a question": ("Savol berish", "Задать вопрос"),
    "Ask the local AI a specific question about this APK. Answers must cite stored evidence.": (
        "Mahalliy AIga ushbu APK haqida aniq savol bering. Javoblar saqlangan dalillarga tayanishi shart.",
        "Задайте локальному ИИ конкретный вопрос об этом APK. Ответы должны ссылаться на сохранённые доказательства.",
    ),
    "Investigation question": ("Tekshiruv savoli", "Вопрос расследования"),
    "Compare with another file": ("Boshqa fayl bilan solishtirish", "Сравнить с другим файлом"),
    "Comparison sample": ("Solishtiriladigan namuna", "Образец для сравнения"),
    "No comparison": ("Solishtirishsiz", "Без сравнения"),
    "Start investigation": ("Tekshiruvni boshlash", "Начать расследование"),
    "Stop": ("Toʻxtatish", "Остановить"),
    "Saved investigations": ("Saqlangan tekshiruvlar", "Сохранённые расследования"),
    "Select an investigation": ("Tekshiruvni tanlang", "Выберите расследование"),
    "Tool": ("Vosita", "Инструмент"),
    "AI reverse-engineering review": (
        "AI teskari muhandislik tekshiruvi",
        "Проверка ИИ с обратной разработкой",
    ),
    "Code and runtime hypotheses ·": ("Kod va ish vaqti farazlari ·", "Гипотезы по коду и выполнению ·"),
    "evidence excerpts ·": ("ta dalil parchasi ·", "фрагментов доказательств ·"),
    "Informational lead · no change to warning level": (
        "Maʼlumot uchun · ogohlantirish darajasi oʻzgarmaydi",
        "Для сведения · уровень предупреждения не меняется",
    ),
    "Needs verification": ("Tekshirish kerak", "Требует проверки"),
    "Evidence and alternative explanation": (
        "Dalillar va muqobil izoh",
        "Доказательства и альтернативное объяснение",
    ),
    "Open source evidence ↗": ("Manba dalilini ochish ↗", "Открыть исходное доказательство ↗"),
    "Possible legitimate use:": (
        "Mumkin boʻlgan qonuniy foydalanish:",
        "Возможное легитимное использование:",
    ),
    "Verify next:": ("Keyingi tekshiruv:", "Проверить далее:"),
    "No additional supported AI hypothesis was retained. This does not establish safety.": (
        "Qoʻshimcha asoslangan AI farazi qolmadi. Bu xavfsizlikni anglatmaydi.",
        "Дополнительных обоснованных гипотез ИИ не осталось. Это не означает безопасность.",
    ),
    # Learned model
    "LEARNED CODE ANALYSIS": ("OʻRGATILGAN MODEL TAHLILI", "АНАЛИЗ ОБУЧЕННОЙ МОДЕЛЬЮ"),
    "Elevated statistical risk": ("Statistik xavf oshgan", "Повышенный статистический риск"),
    "Below the model alert threshold": (
        "Model ogohlantirish chegarasidan past",
        "Ниже порога срабатывания модели",
    ),
    "Model assessment incomplete": ("Model bahosi tugallanmagan", "Оценка модели не завершена"),
    "recognized features": ("ta aniqlangan belgi", "распознанных признаков"),
    "Model": ("Model", "Модель"),
    "Training data until": ("Oʻqitish maʼlumotlari", "Данные обучения до"),
    "Score": ("Ball", "Балл"),
    "Threshold": ("Chegara", "Порог"),
    "Alert": ("Ogohlantirish", "Сигнал"),
    "Decision rule:": ("Qaror qoidasi:", "Правило решения:"),
    ". Each model alone is a statistical signal, not proof of malware.": (
        ". Har bir model alohida olinganda statistik signal, zararli dastur isboti emas.",
        ". Каждая модель по отдельности — статистический сигнал, а не доказательство вредоносности.",
    ),
    "Why the model reached this result": (
        "Model nega bu natijaga keldi",
        "Почему модель пришла к этому результату",
    ),
    "These features influence a statistical prediction. Their presence or absence does not prove intent.": (
        "Bu belgilar statistik bashoratga taʼsir qiladi. Ularning bor-yoʻqligi niyatni isbotlamaydi.",
        "Эти признаки влияют на статистический прогноз. Их наличие или отсутствие не доказывает умысел.",
    ),
    "the model score": ("model balliga taʼsir qiladi", "балл модели"),
    "Raw model output": ("Modelning xom chiqishi", "Необработанный выход модели"),
    "· alert threshold": ("· ogohlantirish chegarasi", "· порог срабатывания"),
    ". Neither value is a malware probability.": (
        ". Bu qiymatlarning hech biri zararlilik ehtimoli emas.",
        ". Ни одно из значений не является вероятностью вредоносности.",
    ),
    # Android details
    "ANDROID APPLICATION": ("ANDROID ILOVASI", "ПРИЛОЖЕНИЕ ANDROID"),
    "Version": ("Versiya", "Версия"),
    "· Target SDK": ("· Maqsadli SDK", "· Целевой SDK"),
    "· Minimum SDK": ("· Minimal SDK", "· Минимальный SDK"),
    "Security review priority": ("Xavfsizlik tekshiruvi ustuvorligi", "Приоритет проверки безопасности"),
    "DEX files parsed": ("Tahlil qilingan DEX fayllar", "Разобранные DEX-файлы"),
    "Requested permissions": ("Soʻralgan ruxsatlar", "Запрошенные разрешения"),
    "Security weaknesses are separate from malware detection. Referenced URLs are not confirmed C2 connections.": (
        "Xavfsizlik zaifliklari zararli dasturni aniqlashdan alohida. Koʻrsatilgan URLlar tasdiqlangan C2 ulanishlari emas.",
        "Уязвимости безопасности отделены от обнаружения вредоносности. Упомянутые URL не являются подтверждёнными C2-соединениями.",
    ),
    "Debuggable:": ("Debug rejimi:", "Отладка:"),
    "· Backup setting:": ("· Zaxira nusxa:", "· Резервное копирование:"),
    "· Cleartext setting:": ("· Shifrlanmagan trafik:", "· Незашифрованный трафик:"),
    "Protection and visibility concerns": ("Himoya va koʻrinish muammolari", "Проблемы защиты и видимости"),
    "These findings explain why code may evade observation. Protection can also occur in legitimate apps.": (
        "Bu topilmalar kod nega kuzatuvdan yashirinishi mumkinligini tushuntiradi. Himoya qonuniy ilovalarda ham uchraydi.",
        "Эти находки объясняют, почему код может уклоняться от наблюдения. Защита встречается и в легитимных приложениях.",
    ),
    "Referenced capabilities": ("Koʻrsatilgan imkoniyatlar", "Упомянутые возможности"),
    "recorded source locations": ("ta qayd etilgan manba joyi", "зафиксированных мест в коде"),
    "Permissions and components": ("Ruxsatlar va komponentlar", "Разрешения и компоненты"),
    "requested permissions": ("ta soʻralgan ruxsat", "запрошенных разрешений"),
    "declared components": ("ta eʼlon qilingan komponent", "объявленных компонентов"),
    "DEX inspection": ("DEX tekshiruvi", "Проверка DEX"),
    "records ·": ("ta yozuv ·", "записей ·"),
    "No Android analysis is recorded for this run. Re-analyze an APK to inspect its manifest and DEX code.": (
        "Bu ishga tushirish uchun Android tahlili qayd etilmagan. Manifest va DEX kodni koʻrish uchun APKni qayta tahlil qiling.",
        "Для этого запуска нет анализа Android. Повторите анализ APK, чтобы изучить манифест и DEX-код.",
    ),
    "No configured Android security rule matched. This does not establish safety.": (
        "Sozlangan Android xavfsizlik qoidalaridan hech biri mos kelmadi. Bu xavfsizlikni anglatmaydi.",
        "Ни одно настроенное правило безопасности Android не сработало. Это не означает безопасность.",
    ),
    "unspecified": ("koʻrsatilmagan", "не указано"),
    "unresolved": ("aniqlanmagan", "не определено"),
    "Reading Android analysis…": ("Android tahlili oʻqilmoqda…", "Чтение анализа Android…"),
    # Indicators and relations
    "URLs, domains and IP addresses extracted from APKs. They are candidates, not confirmed connections.": (
        "APKlardan ajratilgan URL, domen va IP manzillar. Ular nomzodlar, tasdiqlangan ulanishlar emas.",
        "URL, домены и IP-адреса, извлечённые из APK. Это кандидаты, а не подтверждённые соединения.",
    ),
    "Export CSV ↓": ("CSV eksport ↓", "Экспорт CSV ↓"),
    "Search indicators": ("Indikatorlarni qidirish", "Поиск индикаторов"),
    "Filter indicator value…": ("Indikator qiymati boʻyicha filtr…", "Фильтр по значению индикатора…"),
    "Related local samples": ("Bogʻliq mahalliy namunalar", "Связанные локальные образцы"),
    "Shared indicators explain these links; they do not establish common family attribution.": (
        "Bu bogʻlanishlar umumiy indikatorlarga asoslangan; ular umumiy oilaga mansublikni isbotlamaydi.",
        "Эти связи основаны на общих индикаторах; они не доказывают принадлежность к одному семейству.",
    ),
    # Notes, reports, history
    "Analyst notebook": ("Tahlilchi daftari", "Блокнот аналитика"),
    "New note": ("Yangi qayd", "Новая заметка"),
    "Save note": ("Qaydni saqlash", "Сохранить заметку"),
    "Generate report": ("Hisobot yaratish", "Создать отчёт"),
    "Each report is a fixed snapshot of the findings at the time it was generated.": (
        "Har bir hisobot yaratilgan paytdagi topilmalarning qatʼiy surati.",
        "Каждый отчёт — фиксированный снимок находок на момент его создания.",
    ),
    "Report sections (identity and coverage are always included)": (
        "Hisobot boʻlimlari (identifikatsiya va qamrov doim kiritiladi)",
        "Разделы отчёта (идентификация и покрытие включаются всегда)",
    ),
    "Audit trail": ("Audit izi", "Журнал аудита"),
    # Settings and administration
    "Your profile": ("Profilingiz", "Ваш профиль"),
    "Profile email": ("Profil elektron pochtasi", "Электронная почта профиля"),
    "Current password": ("Joriy parol", "Текущий пароль"),
    "New password": ("Yangi parol", "Новый пароль"),
    "Update profile and sign out": ("Profilni yangilash va chiqish", "Обновить профиль и выйти"),
    "Updating your email or password signs out all your sessions. Workspace memberships are retained.": (
        "Elektron pochta yoki parolni yangilash barcha seanslardan chiqaradi. Ish maydoni aʼzoliklari saqlanadi.",
        "Изменение почты или пароля завершает все сеансы. Членство в рабочих пространствах сохраняется.",
    ),
    "New workspace": ("Yangi ish maydoni", "Новое рабочее пространство"),
    "Create workspace": ("Ish maydoni yaratish", "Создать рабочее пространство"),
    "Create private workspace": ("Shaxsiy ish maydoni yaratish", "Создать личное пространство"),
    "Workspace members": ("Ish maydoni aʼzolari", "Участники пространства"),
    "Registered user email": (
        "Roʻyxatdan oʻtgan foydalanuvchi pochtasi",
        "Почта зарегистрированного пользователя",
    ),
    "Role": ("Rol", "Роль"),
    "Save membership": ("Aʼzolikni saqlash", "Сохранить участника"),
    "Workspace policy": ("Ish maydoni siyosati", "Политика пространства"),
    "Allow opt-in external hash lookups": (
        "Rozilik bilan tashqi xesh tekshiruvlariga ruxsat berish",
        "Разрешить внешние проверки хешей по согласию",
    ),
    "Retention days": ("Saqlash muddati (kun)", "Срок хранения (дней)"),
    "Save policy": ("Siyosatni saqlash", "Сохранить политику"),
    "Engine availability": ("Dvigatellar mavjudligi", "Доступность движков"),
    "Engines & diagnostics": ("Dvigatellar va diagnostika", "Движки и диагностика"),
    "Check connection": ("Ulanishni tekshirish", "Проверить подключение"),
    "Local models": ("Mahalliy modellar", "Локальные модели"),
    "Resource and queue health": ("Resurslar va navbat holati", "Состояние ресурсов и очередей"),
    "admin": ("administrator", "администратор"),
    "analyst": ("tahlilchi", "аналитик"),
    "viewer": ("kuzatuvchi", "наблюдатель"),
    # Status badges
    "queued": ("navbatda", "в очереди"),
    "running": ("bajarilmoqda", "выполняется"),
    "completed": ("yakunlandi", "завершено"),
    "partial": ("qisman", "частично"),
    "failed": ("muvaffaqiyatsiz", "ошибка"),
    "cancelled": ("bekor qilindi", "отменено"),
    "unavailable": ("mavjud emas", "недоступно"),
    "skipped": ("oʻtkazib yuborildi", "пропущено"),
    "submitted": ("yuborildi", "отправлено"),
    "waiting for analysis": ("tahlil kutilmoqda", "ожидает анализа"),
    "not generated": ("yaratilmagan", "не создано"),
    "not run": ("ishga tushirilmagan", "не запускалось"),
    "limited": ("cheklangan", "ограничено"),
    "review": ("tekshirish", "проверка"),
    "inconclusive": ("aniq emas", "неопределённо"),
    "quarantine": ("karantin", "карантин"),
    "no detection": ("aniqlanmadi", "не обнаружено"),
    "suspicious": ("shubhali", "подозрительно"),
    "high risk": ("yuqori xavf", "высокий риск"),
    "malicious": ("zararli", "вредоносно"),
    "unknown": ("nomaʼlum", "неизвестно"),
    "extracted candidate": ("ajratilgan nomzod", "извлечённый кандидат"),
    "local": ("mahalliy", "локально"),
    "opt in": ("rozilik bilan", "по согласию"),
    "elevated": ("oshgan", "повышенный"),
    "below threshold": ("chegaradan past", "ниже порога"),
    "low": ("past", "низкий"),
    "medium": ("oʻrta", "средний"),
    "high": ("yuqori", "высокий"),
    "critical": ("kritik", "критический"),
    "info": ("maʼlumot", "инфо"),
    "error": ("xato", "ошибка"),
    "ok": ("OK", "OK"),
    "APK": ("APK", "APK"),
    "Evidence": ("Dalil", "Доказательство"),
}


T.update(
    {
        "Login required": ("Tizimga kiring.", "Войдите в систему."),
        "Invalid credentials": ("Elektron pochta yoki parol notoʻgʻri.", "Неверный адрес почты или пароль."),
        "Enter a valid email address.": (
            "Toʻgʻri elektron pochta manzilini kiriting.",
            "Введите корректный адрес электронной почты.",
        ),
        "Use a password with 8 to 256 characters.": (
            "Parol 8 dan 256 tagacha belgidan iborat boʻlishi kerak.",
            "Пароль должен содержать от 8 до 256 символов.",
        ),
        "Check the submitted values and try again.": (
            "Kiritilgan maʼlumotlarni tekshirib, qayta urining.",
            "Проверьте введённые данные и повторите попытку.",
        ),
        "Registration disabled; contact workspace admin": (
            "Roʻyxatdan oʻtish yopiq. Administratorga murojaat qiling.",
            "Регистрация закрыта. Обратитесь к администратору.",
        ),
        "Account cannot be registered": (
            "Hisob yaratib boʻlmadi. Elektron pochta manzilini tekshiring.",
            "Не удалось создать аккаунт. Проверьте адрес почты.",
        ),
        "No workspace membership": (
            "Ish maydoniga kirish huquqingiz yoʻq.",
            "У вас нет доступа к рабочему пространству.",
        ),
        "Current password is incorrect": ("Joriy parol notoʻgʻri.", "Текущий пароль неверен."),
        "Email is already in use": ("Bu elektron pochta band.", "Этот адрес уже используется."),
        "Workspace not found": ("Ish maydoni topilmadi.", "Рабочее пространство не найдено."),
        "User must register first": (
            "Foydalanuvchi avval roʻyxatdan oʻtishi kerak.",
            "Сначала пользователь должен зарегистрироваться.",
        ),
        "Cannot change your own role": ("Oʻz rolingizni oʻzgartira olmaysiz.", "Нельзя изменить свою роль."),
        "Sample not found": ("Namuna topilmadi.", "Образец не найден."),
        "Analysis not found": ("Tahlil topilmadi.", "Анализ не найден."),
        "Workspace analysis queue is full": (
            "Tahlil navbati toʻla. Keyinroq urining.",
            "Очередь анализа заполнена. Повторите позже.",
        ),
        "Workspace storage quota exceeded": (
            "Ish maydonida boʻsh joy yetarli emas.",
            "Недостаточно места в рабочем пространстве.",
        ),
        "Wait for analysis to finish": ("Tahlil tugashini kuting.", "Дождитесь завершения анализа."),
        "Wait for analysis to finish or cancel it": (
            "Tahlil tugashini kuting yoki uni bekor qiling.",
            "Дождитесь окончания анализа или отмените его.",
        ),
        "Report not ready": ("Hisobot hali tayyor emas.", "Отчёт ещё не готов."),
        "Report not found": ("Hisobot topilmadi.", "Отчёт не найден."),
        "Android sandbox unavailable": (
            "Android sinov muhiti hozir ishlamayapti.",
            "Изолированная среда Android сейчас недоступна.",
        ),
        "Rate limit exceeded": (
            "Soʻrovlar juda koʻp. Birozdan keyin qayta urining.",
            "Слишком много запросов. Повторите позже.",
        ),
        "Session is no longer authorized": ("Seans tugadi. Qayta kiring.", "Сеанс завершён. Войдите снова."),
        "Invalid CSRF token": (
            "Sahifani yangilang va qayta urining.",
            "Обновите страницу и повторите попытку.",
        ),
        "Analyst role required": ("Tahlilchi huquqi kerak.", "Необходимы права аналитика."),
        "Workspace administrator required": (
            "Administrator huquqi kerak.",
            "Необходимы права администратора.",
        ),
        "Access denied.": ("Ruxsat yoʻq.", "Доступ запрещён."),
        "Item not found.": ("Maʼlumot topilmadi.", "Данные не найдены."),
        "Try again": ("Qayta urinish", "Повторить"),
        "Analysis starts after upload. The results show which checks ran.": (
            "Tahlil fayl yuklangach boshlanadi. Natijalarda qaysi tekshiruvlar bajarilgani koʻrsatiladi.",
            "Анализ начнётся после загрузки. В результатах будет видно, какие проверки выполнены.",
        ),
        "Request failed. Please try again.": (
            "Soʻrov bajarilmadi. Qayta urining.",
            "Не удалось выполнить запрос. Попробуйте ещё раз.",
        ),
        "Connection failed. Please try again.": (
            "Ulanib boʻlmadi. Qayta urining.",
            "Не удалось подключиться. Повторите попытку.",
        ),
        "Upload failed. Please try again.": (
            "Yuklab boʻlmadi. Qayta urining.",
            "Не удалось загрузить файл. Повторите попытку.",
        ),
        "Sample exceeds size limit": (
            "Fayl hajmi ruxsat etilgan chegaradan oshdi.",
            "Превышен допустимый размер файла.",
        ),
        "Empty sample": ("Fayl boʻsh.", "Файл пуст."),
        "Only Android APK packages are supported; upload an APK containing AndroidManifest.xml and DEX/resources.": (
            "Android ilovasining yaroqli paketini yuklang.",
            "Загрузите корректный пакет приложения Android.",
        ),
        "Upload time limit exceeded": ("Yuklash vaqti tugadi.", "Время загрузки истекло."),
        "This APK exceeds the 128 MB upload limit.": (
            "APK hajmi 128 MB dan katta.",
            "Размер APK превышает 128 МБ.",
        ),
        "Upload connection failed. Please try again.": (
            "Yuklashda aloqa uzildi. Qayta urining.",
            "Соединение прервано. Загрузите файл ещё раз.",
        ),
        "Upload timed out. Please try again.": (
            "Yuklash vaqti tugadi. Qayta urining.",
            "Время загрузки истекло. Повторите попытку.",
        ),
        "Upload cancelled.": ("Yuklash bekor qilindi.", "Загрузка отменена."),
        "The upload response was incomplete. Check your library before retrying.": (
            "Javob toʻliq kelmadi. Qayta urinishdan oldin kutubxonani tekshiring.",
            "Получен неполный ответ. Проверьте библиотеку перед повторной загрузкой.",
        ),
        "Report generation failed. Please try again.": (
            "Hisobot tayyorlanmadi. Qayta urining.",
            "Не удалось создать отчёт. Повторите попытку.",
        ),
        "No evidence recorded for this view.": ("Bu boʻlimda dalillar yoʻq.", "В этом разделе нет данных."),
        "Your next investigation starts with an APK.": (
            "Tahlilni boshlash uchun APK yuklang.",
            "Загрузите APK, чтобы начать анализ.",
        ),
        "Generate a report after the analysis finishes.": (
            "Tahlil tugagach hisobot yarating.",
            "Создайте отчёт после завершения анализа.",
        ),
        "Request queued. Results will update here automatically.": (
            "Soʻrov navbatda. Natijalar avtomatik yangilanadi.",
            "Запрос в очереди. Результаты обновятся автоматически.",
        ),
        "No dynamic execution has been performed.": (
            "Dinamik tahlil oʻtkazilmagan.",
            "Динамический анализ не проводился.",
        ),
        "No reputation results. Unknown does not mean clean.": (
            "Obroʻ tekshiruvi natijasi yoʻq. Xavfsizlik tasdiqlanmadi.",
            "Нет данных о репутации. Безопасность не подтверждена.",
        ),
        "Review saved": ("Koʻrik natijasi saqlandi.", "Результат проверки сохранён."),
        "Policy saved": ("Siyosat saqlandi.", "Правила сохранены."),
        "Membership saved": ("Aʼzolik saqlandi.", "Участие сохранено."),
        "rules": ("qoidalar", "правила"),
        "intelligence": ("tahdid maʼlumotlari", "данные об угрозах"),
        "dynamic": ("dinamik tahlil", "динамический анализ"),
        "ai": ("sunʼiy intellekt", "искусственный интеллект"),
        "notes": ("izohlar", "заметки"),
    }
)


T.update(
    {
        "AI review failed. Try generating the summary again.": (
            "AI tahlili bajarilmadi. Xulosani qayta yarating.",
            "Анализ ИИ не удался. Попробуйте создать сводку ещё раз.",
        ),
        "See technical details for the diagnostic.": (
            "Sababini texnik tafsilotlarda koʻring.",
            "Причина указана в технических сведениях.",
        ),
        "hours": ("soat", "ч"),
        "current": ("dolzarb", "актуальны"),
        "stale": ("eskirgan", "устарели"),
        "Malware triage score; Android security review priority is shown separately. Neither score is a probability.": (
            "Ball tekshiruv ustuvorligini bildiradi. U zararlilik ehtimolini oʻlchamaydi.",
            "Балл показывает приоритет проверки. Он не измеряет вероятность заражения.",
        ),
        "Percentage of the configured risk scale, not a statistical probability of malware.": (
            "Ball tekshiruv ustuvorligini bildiradi. U zararlilik ehtimolini oʻlchamaydi.",
            "Балл показывает приоритет проверки. Он не измеряет вероятность заражения.",
        ),
        "Preliminary result; analysis is continuing. Malware triage score; Android security review priority is shown separately. Neither score is a probability.": (
            "Tahlil davom etmoqda. Ball tekshiruv ustuvorligini bildiradi. U zararlilik ehtimolini oʻlchamaydi.",
            "Анализ продолжается. Балл показывает приоритет проверки. Он не измеряет вероятность заражения.",
        ),
        "Preliminary result; analysis is continuing. Percentage of the configured risk scale, not a statistical probability of malware.": (
            "Tahlil davom etmoqda. Ball tekshiruv ustuvorligini bildiradi. U zararlilik ehtimolini oʻlchamaydi.",
            "Анализ продолжается. Балл показывает приоритет проверки. Он не измеряет вероятность заражения.",
        ),
    }
)


T.update(
    {
        "Workspace hash lookups are disabled. An administrator can enable them in Settings → Workspace policy.": (
            "Xeshlarni tekshirish oʻchirilgan. Administrator uni sozlamalardagi ish maydoni siyosatida yoqishi mumkin.",
            "Проверка хешей отключена. Администратор может включить её в настройках рабочего пространства.",
        ),
        "External connections are disabled. The operator must set OFFLINE_MODE=false and restart the services.": (
            "Tashqi ulanishlar oʻchirilgan. Operator OFFLINE_MODE=false qiymatini oʻrnatib, xizmatlarni qayta ishga tushirishi kerak.",
            "Внешние подключения отключены. Оператору нужно установить OFFLINE_MODE=false и перезапустить службы.",
        ),
        "Android VM broker is not ready": (
            "Android sinov muhiti hali tayyor emas.",
            "Среда Android ещё не готова.",
        ),
        "Android VM broker is unavailable; check the sandbox service and KVM readiness.": (
            "Android sinov muhiti ishlamayapti. Sinov xizmati va KVM holatini tekshiring.",
            "Среда Android недоступна. Проверьте службу изоляции и KVM.",
        ),
    }
)


def main():
    root = Path(__file__).resolve().parents[1] / "apps/web/components"
    for index, (name, const) in enumerate((("i18n-uz.ts", "UZ"), ("i18n-ru.ts", "RU"))):
        entries = {k: v[index] for k, v in sorted(T.items())}
        body = json.dumps(entries, ensure_ascii=False, indent=1)
        (root / name).write_text(
            "// GENERATED by scripts/i18n_table.py — edit the table there, then regenerate.\n"
            f"export const {const}: Record<string, string> = {body};\n"
        )
        # The PDF/HTML report uses the same dictionaries (services/reports/i18n.py).
        reports = root.parents[2] / "services/reports/i18n"
        reports.mkdir(exist_ok=True)
        (reports / f"{const.lower()}.json").write_text(
            json.dumps(entries, ensure_ascii=False, indent=1) + "\n"
        )
    print("wrote", len(T), "entries per language")


if __name__ == "__main__":
    main()
