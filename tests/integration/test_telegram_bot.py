"""Telegram bot: same check as the website, protections against abuse, answers in the chat."""

import shutil
from datetime import timedelta
from pathlib import Path

import pytest

from apps.api.aegis.db import session_scope
from apps.api.aegis.models import Analysis, Stage, TelegramRequest, TelegramUser, User, now
from services.telegram import core
from services.telegram.bot import Bot

APK = Path("fixtures/ingestion.apk")


class FakeTelegram:
    """Records what the bot sends; serves files from local paths."""

    def __init__(self):
        self.sent = []
        self.files = {}

    def call(self, method, files=None, **params):
        self.sent.append((method, params))
        if method == "sendMessage":
            return {"message_id": len(self.sent)}
        if method == "getFile":
            return {"file_path": params["file_id"]}
        return {}

    def download(self, file_path, target, limit):
        shutil.copyfile(self.files[file_path], target)

    def texts(self):
        return [p["text"] for m, p in self.sent if m == "sendMessage"]


@pytest.fixture
def bot(monkeypatch):
    from services.worker import tasks

    monkeypatch.setattr(tasks, "dispatch", lambda _: None)
    monkeypatch.setattr(core, "report_pdf", lambda *a: Path(__file__))  # any small file
    api = FakeTelegram()
    return Bot(api), api


def message(user=1001, text=None, document=None, lang="en"):
    m = {"from": {"id": user, "language_code": lang}, "chat": {"id": user}}
    if text:
        m["text"] = text
    if document:
        m["document"] = document
    return m


def apk(api, name="app.apk", path=APK, file_id=None):
    file_id = file_id or name
    api.files[file_id] = path
    return {"file_id": file_id, "file_name": name, "file_size": path.stat().st_size}


def finish_check(sample_id):
    with session_scope() as db:
        run = db.query(Analysis).filter(Analysis.sample_id == sample_id).one()
        run.status = "completed"
        run.finished_at = now()
        for stage in db.query(Stage).filter(Stage.analysis_id == run.id):
            stage.status = "completed"


def test_file_is_checked_through_the_same_pipeline_and_answered(bot, monkeypatch):
    from apps.api.aegis.config import settings

    monkeypatch.setattr(settings(), "automatic_ai", False)
    b, api = bot
    b.handle(message(document=apk(api), lang="uz"))
    # One message: "downloading", then edited in place into the live progress message.
    assert len(api.texts()) == 1 and "yuklab olinmoqda" in api.texts()[0]
    method, params = api.sent[-1]
    assert method == "editMessageText" and params["message_id"] == 1
    assert "Tahlilga tayyorlanmoqda" in params["text"] and "0%" in params["text"]
    assert "/status" not in params["text"]
    with session_scope() as db:
        request = db.query(TelegramRequest).one()
        assert request.status == "waiting" and not request.cached and request.card_message_id == 1
        sample_id, request_id = request.sample_id, request.id
        # The bot's account can never sign in to the website.
        assert db.get(User, db.get(TelegramUser, 1001).user_id).active is False
    count = len(api.sent)
    b.deliver()
    assert len(api.sent) == count  # nothing changed: no edit
    with session_scope() as db:
        run = db.query(Analysis).one()
        run.status = "running"
        stage = db.query(Stage).filter(Stage.name == "metadata").one()
        stage.status = "completed"
    b.deliver()
    method, params = api.sent[-1]
    assert method == "editMessageText" and params["message_id"] == 1
    assert "8 ta tekshiruvdan 1 tasi bajarildi" in params["text"] and "▰" in params["text"]
    finish_check(sample_id)
    b.deliver()
    assert len(api.texts()) == 2
    assert "Nima qilish kerak" in api.texts()[-1]  # the plain explanation, in Uzbek
    answer = next(p for m, p in reversed(api.sent) if m == "sendMessage")
    buttons = [b["callback_data"] for row in answer["reply_markup"]["inline_keyboard"] for b in row]
    assert buttons == [
        f"r:more:uz:0:{request_id}",
        f"r:pdf:uz:0:{request_id}",
        f"r:lang:uz:0:{request_id}",
        f"r:lang:ru:0:{request_id}",
        f"r:lang:en:0:{request_id}",
    ]
    assert all(len(b.encode()) <= 64 for b in buttons)  # Telegram's limit
    assert ("deleteMessage", {"chat_id": 1001, "message_id": 1}) in api.sent  # progress removed
    assert not any(m == "sendDocument" for m, _ in api.sent)  # the PDF only when asked for
    with session_scope() as db:
        assert db.query(TelegramRequest).one().status == "answered"
    tap = {"id": "q", "data": f"r:pdf:uz:0:{request_id}", "message": {"message_id": 9, "chat": {"id": 1001}}}
    b.button({**tap, "from": {"id": 2002}})  # someone else's answer: nothing is sent
    assert not any(m == "sendDocument" for m, _ in api.sent)
    b.button({**tap, "from": {"id": 1001}})
    assert api.sent[-1][0] == "sendDocument" and api.sent[-1][1]["reply_to_message_id"] == "9"
    count = len(api.sent)
    b.button({**tap, "from": {"id": 1001}})  # a repeated tap does not send it twice
    assert not any(m == "sendDocument" for m, _ in api.sent[count:])
    # "More details" expands the same message; the language buttons rewrite it in another language.
    b.button({**tap, "from": {"id": 1001}, "data": f"r:more:uz:0:{request_id}"})
    method, params = api.sent[-1]
    assert method == "editMessageText" and params["message_id"] == 9
    assert "Tafsilotlar" in params["text"] and "SHA-256" in params["text"]
    assert params["reply_markup"]["inline_keyboard"][0][0]["callback_data"] == f"r:hide:uz:1:{request_id}"
    b.button({**tap, "from": {"id": 1001}, "data": f"r:lang:ru:1:{request_id}"})
    params = api.sent[-1][1]
    assert "Подробности" in params["text"] and "Что делать" in params["text"]
    b.button({**tap, "from": {"id": 1001}, "data": f"r:hide:ru:1:{request_id}"})
    assert "Подробности" not in api.sent[-1][1]["text"]
    with session_scope() as db:
        assert db.get(TelegramUser, 1001).language == "uz"  # the user's own setting is unchanged


def test_cancel_button_stops_the_check(bot):
    b, api = bot
    b.handle(message(document=apk(api)))
    card = api.sent[-1][1]
    assert card["reply_markup"]["inline_keyboard"][0][0]["text"] == "✖ Cancel check"
    with session_scope() as db:
        request_id = db.query(TelegramRequest).one().id
    tap = {"id": "q", "from": {"id": 1001}, "message": {"message_id": 1, "chat": {"id": 1001}}}
    b.button({**tap, "from": {"id": 2002}, "data": "c:yes:" + request_id})  # not theirs
    with session_scope() as db:
        assert db.query(TelegramRequest).one().status == "waiting"
    b.button({**tap, "data": "c:ask:" + request_id})  # asks once more
    labels = [x["text"] for x in api.sent[-1][1]["reply_markup"]["inline_keyboard"][0]]
    assert labels == ["✔ Yes, cancel", "↩ Keep checking"]
    b.button({**tap, "data": "c:no:" + request_id})
    assert api.sent[-1][1]["reply_markup"]["inline_keyboard"][0][0]["text"] == "✖ Cancel check"
    b.button({**tap, "data": "c:yes:" + request_id})
    assert "was cancelled" in api.sent[-1][1]["text"] and "reply_markup" not in api.sent[-1][1]
    with session_scope() as db:
        assert db.query(TelegramRequest).one().status == "cancelled"
        assert db.query(Analysis).one().status == "cancelled"
    count = len(api.sent)
    b.deliver()
    assert len(api.sent) == count  # nothing more about the cancelled file
    b.handle(message(document=apk(api, name="again.apk")))  # and the next file is accepted
    assert "Cancel check" in str(api.sent[-1][1].get("reply_markup"))


def test_already_checked_file_is_answered_at_once_and_is_free(bot, monkeypatch):
    from apps.api.aegis.config import settings

    monkeypatch.setattr(settings(), "automatic_ai", False)
    monkeypatch.setattr(settings(), "telegram_daily_limit", 1)
    b, api = bot
    b.handle(message(document=apk(api)))
    with session_scope() as db:
        finish_check(db.query(TelegramRequest).one().sample_id)
    b.deliver()
    # Another user sends the same file: instant answer, not counted against any limit.
    b.handle(message(user=2002, document=apk(api, name="photo.jpg.apk")))
    assert "already checked" in api.texts()[-1]
    assert "photo.jpg.apk" in api.texts()[-1]  # each user sees the name they sent
    with session_scope() as db:
        assert db.query(TelegramRequest).filter(TelegramRequest.cached.is_(True)).count() == 1


def test_one_file_at_a_time_and_daily_limit(bot, monkeypatch):
    from apps.api.aegis.config import settings

    b, api = bot
    second = APK.parent / "second-test.apk"
    second.write_bytes(APK.read_bytes() + b"second")
    try:
        b.handle(message(document=apk(api)))
        b.handle(message(document=apk(api, name="b.apk", path=second)))
        assert "still being checked" in api.texts()[-1]
        with session_scope() as db:
            db.query(TelegramRequest).update({"status": "answered"})
        monkeypatch.setattr(settings(), "telegram_daily_limit", 1)
        b.handle(message(document=apk(api, name="b.apk", path=second)))
        assert "limit of 1 new files" in api.texts()[-1]
    finally:
        second.unlink(missing_ok=True)


def test_global_queue_limit(bot, monkeypatch):
    from apps.api.aegis.config import settings

    b, api = bot
    monkeypatch.setattr(settings(), "telegram_queue_limit", 1)
    b.handle(message(document=apk(api)))
    other = APK.parent / "other-test.apk"
    other.write_bytes(APK.read_bytes() + b"other")
    try:
        b.handle(message(user=3003, document=apk(api, name="c.apk", path=other)))
        assert "busy" in api.texts()[-1]
    finally:
        other.unlink(missing_ok=True)


def test_size_and_type_checks_and_bad_file_block(bot):
    b, api = bot
    b.handle(message(document={"file_id": "x", "file_name": "big.apk", "file_size": 50 * 1024 * 1024}))
    assert "larger than 20 MB" in api.texts()[-1]
    for i in range(core.BAD_FILES):
        b.handle(message(document={"file_id": f"d{i}", "file_name": "notes.pdf", "file_size": 10}))
    assert "paused for 24 hours" in api.texts()[-1]
    count = len(api.sent)
    b.handle(message(document=apk(api)))
    assert len(api.sent) == count  # blocked: ignored
    # A renamed non-APK file is refused by the same check as the website.
    not_apk = APK.parent / "fake-test.apk"
    not_apk.write_bytes(b"not an android app")
    try:
        b.handle(message(user=4004, document=apk(api, name="fake.apk", path=not_apk)))
        assert "not an Android app" in api.texts()[-1]
    finally:
        not_apk.unlink(missing_ok=True)


def test_flood_block_and_admin_unban(bot, monkeypatch):
    from apps.api.aegis.config import settings

    b, api = bot
    for _ in range(core.FLOOD_MESSAGES + 1):
        b.handle(message(text="hi"))
    assert "paused for 1 hour" in api.texts()[-1]
    with session_scope() as db:
        assert core.aware(db.get(TelegramUser, 1001).blocked_until) > now() + timedelta(minutes=50)
    monkeypatch.setattr(settings(), "telegram_admin_ids", "9")
    b.handle(message(user=5005, text="/unban 1001"))  # not an admin: no effect
    with session_scope() as db:
        assert core.blocked(db.get(TelegramUser, 1001))
    b.handle(message(user=9, text="/unban 1001"))
    b.handle(message(user=9, text="/ban 7007"))
    with session_scope() as db:
        assert not core.blocked(db.get(TelegramUser, 1001))
        assert db.get(TelegramUser, 7007).banned


def test_language_buttons(bot):
    b, api = bot
    # First contact: a greeting in all three languages, with the detected language ticked.
    b.handle(message(text="/start", lang="ru"))
    method, params = api.sent[-1]
    assert "Tilni tanlang · Выберите язык · Choose your language" in params["text"]
    buttons = [row[0]["text"] for row in params["reply_markup"]["inline_keyboard"]]
    assert buttons == ["🇺🇿 Oʻzbekcha", "🇷🇺 Русский ✓", "🇬🇧 English"]
    # A tap changes the language and rewrites the same message in it.
    tap = {
        "id": "q1",
        "from": {"id": 1001},
        "data": "lang:uz",
        "message": {"message_id": 77, "chat": {"id": 1001}},
    }
    b.button(tap)
    method, params = api.sent[-1]
    assert method == "editMessageText" and params["message_id"] == 77
    assert "Menga Android ilova faylini" in params["text"]
    assert params["reply_markup"]["inline_keyboard"][0][0]["text"] == "🌐 Tilni oʻzgartirish"
    with session_scope() as db:
        assert db.get(TelegramUser, 1001).language == "uz"
    # "Change language" turns the message back into the picker, with Uzbek ticked.
    b.button({**tap, "data": "lang:menu"})
    buttons = [row[0]["text"] for row in api.sent[-1][1]["reply_markup"]["inline_keyboard"]]
    assert buttons[0] == "🇺🇿 Oʻzbekcha ✓"
    # Later help messages carry the change-language button.
    b.handle(message(text="hello"))
    assert api.sent[-1][1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"] == "lang:menu"


def test_token_is_removed_from_errors():
    import httpx

    from services.telegram.bot import TelegramAPI, TelegramError

    def fail(request):
        raise httpx.ConnectError("cannot reach " + str(request.url))

    api = TelegramAPI("123:SECRET", client=httpx.Client(transport=httpx.MockTransport(fail)))
    with pytest.raises(TelegramError) as caught:
        api.call("getMe")
    assert "SECRET" not in str(caught.value) and "<token>" in str(caught.value)


def test_blocks_get_longer_for_repeat_offenders():
    with session_scope() as db:
        row = core.account(db, 8008)
        moment = now()
        lengths = []
        for day in range(5):
            at = moment + timedelta(days=day * 2)
            lengths.append(core.block(db, row, at))
        assert lengths == ["1 hour", "6 hours", "24 hours", "7 days", "7 days"]
        # Non-APK spam starts at 24 hours even for a first offence.
        other = core.account(db, 8009)
        assert core.block(db, other, moment, first=2) == "24 hours"


def test_files_sent_while_waiting_lead_to_a_block(bot):
    b, api = bot
    second = APK.parent / "wait-test.apk"
    second.write_bytes(APK.read_bytes() + b"wait")
    try:
        b.handle(message(document=apk(api)))  # being checked
        for i in range(core.REFUSED_FILES):
            b.handle(message(document=apk(api, name=f"w{i}.apk", path=second)))
        assert "sent while waiting. You are paused for 1 hour" in api.texts()[-1]
        with session_scope() as db:
            assert core.blocked(db.get(TelegramUser, 1001))
    finally:
        second.unlink(missing_ok=True)


def test_status_recovers_interrupted_private_delivery(bot, monkeypatch):
    from apps.api.aegis.config import settings

    b, api = bot
    monkeypatch.setattr(settings(), "automatic_ai", False)
    b.handle(message(document=apk(api, name="my<test>.apk")))
    with session_scope() as db:
        req = db.query(TelegramRequest).one()
        sid = req.sample_id
        db.delete(req)
        run = db.query(Analysis).one()
        run.status = "running"
        db.query(Stage).filter(Stage.name == "android").one().status = "running"
    b.handle(message(user=2002, text="/status"))
    assert "No check found" in api.texts()[-1]
    b.handle({**message(text="/status"), "chat": {"id": -123}})
    assert "private chat" in api.texts()[-1]
    b.handle(message(text="/status"))
    assert "Inspecting Android code" in api.texts()[-1]
    assert "my_test_.apk" in api.texts()[-1]
    first = len(api.sent)
    b.handle(message(text="/status"))
    # A second /status moves the progress message down instead of adding another one.
    assert api.sent[first][0] == "deleteMessage"
    with session_scope() as db:
        assert db.query(TelegramRequest).one().chat_id == 1001
    finish_check(sid)
    b.deliver()
    assert "pdf:" in str(api.sent[-2][1].get("reply_markup"))
    b.handle(message(text="/status"))
    assert "pdf:" in str(api.sent[-1][1].get("reply_markup"))


def test_intake_exception_is_visible_but_does_not_leak_internal_errors(bot, monkeypatch):
    from services.analysis import submit

    def fail(*args):
        raise TypeError("internal model mismatch")

    b, api = bot
    monkeypatch.setattr(submit, "register_upload", fail)
    b.handle(message(document=apk(api), lang="ru"))
    assert "Не удалось" in api.texts()[-1]
    assert "/status" in api.texts()[-1]
    assert "internal" not in api.texts()[-1]
    with session_scope() as db:
        assert db.query(TelegramRequest).count() == 0
