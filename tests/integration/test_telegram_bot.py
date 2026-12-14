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
    assert "Fayl qabul qilindi" in api.texts()[-1]
    with session_scope() as db:
        request = db.query(TelegramRequest).one()
        assert request.status == "waiting" and not request.cached
        sample_id = request.sample_id
        # The bot's account can never sign in to the website.
        assert db.get(User, db.get(TelegramUser, 1001).user_id).active is False
    b.deliver()
    assert len(api.texts()) == 1  # still checking: nothing sent yet
    finish_check(sample_id)
    b.deliver()
    assert "Nima qilish kerak" in api.texts()[-1]  # the plain explanation, in Uzbek
    assert any(m == "sendDocument" for m, _ in api.sent)  # and the PDF
    with session_scope() as db:
        assert db.query(TelegramRequest).one().status == "answered"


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
    assert "already checked" in api.texts()[-2]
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
