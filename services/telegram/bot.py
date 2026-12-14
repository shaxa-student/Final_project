"""DroidLens Telegram bot: users send an APK, the bot answers with the plain explanation and PDF.

Run with `python -m services.telegram.bot` (scripts/runtime.py starts it when
TELEGRAM_BOT_TOKEN is set). It uses long polling: it only connects out to Telegram, so the
computer needs no public address. All checking happens in the same system as the website
(services/telegram/core.py).
"""

import html
import logging
import os
import tempfile
import time
from pathlib import Path

import httpx
from fastapi import HTTPException
from sqlalchemy import select

from apps.api.aegis.config import settings
from apps.api.aegis.db import session_scope
from apps.api.aegis.models import Sample, TelegramRequest, TelegramUser, now
from services.reports.i18n import Translator
from services.telegram import core

logger = logging.getLogger("droidlens.bot")
# The "/" menu, in the user's Telegram language (Telegram picks the list by language_code).
COMMANDS = {
    "en": [("start", "How to use the bot"), ("language", "Change language")],
    "uz": [("start", "Botdan qanday foydalanish"), ("language", "Tilni oʻzgartirish")],
    "ru": [("start", "Как пользоваться ботом"), ("language", "Сменить язык")],
}
HELP = "Send me an Android app file (.apk) and I will check whether it is dangerous. I answer in simple words and attach a full PDF report. A check usually takes 5–10 minutes. You can also forward a file from another chat."
LANGUAGES = [("uz", "🇺🇿 Oʻzbekcha"), ("ru", "🇷🇺 Русский"), ("en", "🇬🇧 English")]
# Shown before a language is chosen, so it is written in all three at once.
PICKER = "🌐 <b>Tilni tanlang · Выберите язык · Choose your language</b>"
WELCOME = (
    "👋 <b>DroidLens</b>\n\nIlovalarni xavfsizlikka tekshiruvchi bot · Бот для проверки приложений · An app safety checker\n\n"
    + PICKER
)


def picker(current=None):
    """Three flag buttons; the current language is ticked."""
    return {
        "inline_keyboard": [
            [{"text": label + (" ✓" if code == current else ""), "callback_data": "lang:" + code}]
            for code, label in LANGUAGES
        ]
    }


def change_button(lang):
    return {
        "inline_keyboard": [
            [{"text": "🌐 " + Translator(lang).t("Change language"), "callback_data": "lang:menu"}]
        ]
    }


class TelegramError(Exception):
    pass


class TelegramAPI:
    """Minimal Bot API client. The token is part of every URL, so it is removed from errors."""

    def __init__(self, token, client=None):
        self.token = token
        self.base = f"https://api.telegram.org/bot{token}/"
        self.files = f"https://api.telegram.org/file/bot{token}/"
        self.client = client or httpx.Client(timeout=httpx.Timeout(60, connect=15))

    def _clean(self, exc):
        return TelegramError(str(exc).replace(self.token, "<token>"))

    def call(self, method, files=None, **params):
        try:
            if files:
                r = self.client.post(self.base + method, data=params, files=files)
            else:
                r = self.client.post(self.base + method, json=params)
            data = r.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise self._clean(exc) from None
        if not data.get("ok"):
            raise TelegramError(f"{method}: {data.get('description', 'error')}")
        return data["result"]

    def download(self, file_path, target, limit):
        try:
            with self.client.stream("GET", self.files + file_path) as r:
                r.raise_for_status()
                size = 0
                with open(target, "wb") as out:
                    for chunk in r.iter_bytes():
                        size += len(chunk)
                        if size > limit:
                            raise TelegramError("file too large")
                        out.write(chunk)
        except httpx.HTTPError as exc:
            raise self._clean(exc) from None


class Bot:
    def __init__(self, api, db_factory=session_scope):
        self.api = api
        self.db = db_factory

    # --- sending ---------------------------------------------------------------------------

    def say(self, chat_id, text, lang="en", markup=None, **values):
        message = Translator(lang).t(text)
        for key, value in values.items():
            message = message.replace("{" + key + "}", html.escape(str(value)))
        extra = {"reply_markup": markup} if markup else {}
        self.api.call("sendMessage", chat_id=chat_id, text=message, parse_mode="HTML", **extra)

    def help(self, chat_id, lang):
        self.say(chat_id, HELP, lang, markup=change_button(lang))

    def send_result(self, chat_id, sample_id, lang, filename):
        with self.db() as db:
            text = core.answer_text(db, db.get(Sample, sample_id), lang, filename)
        self.api.call("sendMessage", chat_id=chat_id, text=text, parse_mode="HTML")
        try:
            pdf = core.report_pdf(self.db, sample_id, lang, filename)
            with open(pdf, "rb") as stream:
                self.api.call(
                    "sendDocument",
                    files={
                        "document": (f"{Path(filename).stem[:60]}-DroidLens.pdf", stream, "application/pdf")
                    },
                    chat_id=str(chat_id),
                    caption=Translator(lang).t("Full report (for specialists)"),
                )
        except Exception:  # the chat answer is already sent; a report problem must not hide it
            logger.exception("telegram_report_failed")

    # --- receiving -------------------------------------------------------------------------

    def handle(self, message):
        sender = message.get("from") or {}
        chat_id = (message.get("chat") or {}).get("id")
        if not sender.get("id") or not chat_id or sender.get("is_bot"):
            return
        with self.db() as db:
            first = db.get(TelegramUser, sender["id"]) is None
            row = core.account(db, sender["id"], sender.get("language_code"))
            if core.blocked(row):
                return  # blocked users were told once, when the block started
            flood = core.note_message(db, row)
            lang = row.language
        if flood:
            self.paused(chat_id, "Too many messages. You are paused for {time}.", flood, lang)
            return
        text = (message.get("text") or "").strip()
        if first and not message.get("document") and (not text.startswith("/") or text.startswith("/start")):
            # First contact: greet in all three languages and let the user tap one.
            self.api.call(
                "sendMessage", chat_id=chat_id, text=WELCOME, parse_mode="HTML", reply_markup=picker(lang)
            )
        elif text.startswith("/"):
            self.command(chat_id, sender["id"], text, lang)
        elif message.get("document"):
            self.document(chat_id, sender["id"], message["document"], lang)
        else:
            self.help(chat_id, lang)

    def button(self, query):
        """A tap on a language button: change the language and rewrite that same message."""
        sender = query.get("from") or {}
        data = query.get("data") or ""
        message = query.get("message") or {}
        chat_id = (message.get("chat") or {}).get("id")
        if not sender.get("id") or not chat_id or not data.startswith("lang:"):
            return
        with self.db() as db:
            row = core.account(db, sender["id"], sender.get("language_code"))
            if core.blocked(row) or core.note_message(db, row):
                return
            choice = data[5:]
            if choice in {"uz", "ru", "en"}:
                row.language = choice
            lang = row.language
        self.api.call(
            "answerCallbackQuery", callback_query_id=query["id"], text="✓" if choice != "menu" else ""
        )
        if choice == "menu":
            text, markup = PICKER, picker(lang)
        else:
            text, markup = "✅ " + Translator(lang).t(HELP), change_button(lang)
        self.api.call(
            "editMessageText",
            chat_id=chat_id,
            message_id=message.get("message_id"),
            text=text,
            parse_mode="HTML",
            reply_markup=markup,
        )

    def command(self, chat_id, telegram_id, text, lang):
        name, _, argument = text[1:].partition(" ")
        name = name.split("@")[0].lower()
        if name in {"uz", "ru", "en"}:  # still accepted as a shortcut
            with self.db() as db:
                db.get(TelegramUser, telegram_id).language = name
            self.help(chat_id, name)
        elif name in {"language", "lang", "til", "yazyk"}:
            self.api.call(
                "sendMessage", chat_id=chat_id, text=PICKER, parse_mode="HTML", reply_markup=picker(lang)
            )
        elif name in {"ban", "unban"} and telegram_id in core.admins() and argument.strip().isdigit():
            with self.db() as db:
                target = core.account(db, int(argument.strip()))
                target.banned = name == "ban"
                target.blocked_until = None
            self.say(chat_id, "Done.", lang)
        else:
            self.help(chat_id, lang)

    def document(self, chat_id, telegram_id, document, lang):
        config = settings()
        filename = document.get("file_name") or "file"
        if not filename.lower().endswith(core.EXTENSIONS):
            self.reject(
                chat_id, telegram_id, lang, "Please send an Android app file (.apk, .apks, .xapk or .apkm)."
            )
            return
        limit = config.telegram_max_file_mb * 1024 * 1024
        if (document.get("file_size") or 0) > limit:
            self.say(
                chat_id,
                "The file is larger than {n} MB. Telegram does not let bots download bigger files.",
                lang,
                n=config.telegram_max_file_mb,
            )
            return
        root = config.storage_root
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, temp = tempfile.mkstemp(prefix="telegram-", dir=root)
        os.close(fd)
        temp = Path(temp)
        try:
            info = self.api.call("getFile", file_id=document["file_id"])
            self.api.call("sendChatAction", chat_id=chat_id, action="typing")
            self.api.download(info["file_path"], temp, limit)
            digest = core.sha256(temp)
            with self.db() as db:
                cached = core.ready_sample(db, digest)
                if cached:
                    db.add(
                        TelegramRequest(
                            telegram_id=telegram_id,
                            chat_id=chat_id,
                            sample_id=cached.id,
                            filename=filename,
                            status="answered",
                            cached=True,
                            answered_at=now(),
                        )
                    )
                    cached_id = cached.id
                else:
                    row = db.get(TelegramUser, telegram_id)
                    reason = core.refusal(db, row)
                    busy = core.busy(db)
                    cached_id = None
            if cached_id:
                self.say(chat_id, "This file was already checked. Here is the result.", lang)
                self.send_result(chat_id, cached_id, lang, filename)
                return
            if reason:
                with self.db() as db:
                    paused = core.note_refused(db, db.get(TelegramUser, telegram_id))
                if paused:
                    self.paused(
                        chat_id, "Too many files sent while waiting. You are paused for {time}.", paused, lang
                    )
                else:
                    self.say(chat_id, reason, lang, n=config.telegram_daily_limit)
                return
            if busy:
                self.say(chat_id, "The service is busy right now. Please try again in a few minutes.", lang)
                return
            self.check(chat_id, telegram_id, temp, filename, lang)
        except TelegramError as exc:
            logger.warning("telegram_download_failed: %s", exc)
            self.say(chat_id, "I could not download this file from Telegram. Please send it again.", lang)
        finally:
            temp.unlink(missing_ok=True)

    def check(self, chat_id, telegram_id, temp, filename, lang):
        from services.analysis.storage import store_file
        from services.analysis.submit import register_upload
        from services.worker import tasks

        try:
            values = store_file(temp, filename)
        except HTTPException:
            self.reject(chat_id, telegram_id, lang, "This file is not an Android app, so I cannot check it.")
            return
        with self.db() as db:
            row = db.get(TelegramUser, telegram_id)
            sample, run, _ = register_upload(db, core.workspace(db).id, row.user_id, values)
            db.add(
                TelegramRequest(
                    telegram_id=telegram_id, chat_id=chat_id, sample_id=sample.id, filename=filename
                )
            )
            db.flush()
            ahead = core.queue_position(db) - 1
            run_id, queued = run.id, run.status == "queued"
        if queued:
            tasks.dispatch(run_id)
        self.say(
            chat_id,
            "File received: <b>{name}</b>. I am checking it now; this usually takes 5–10 minutes. I will send the result here.",
            lang,
            name=filename,
        )
        if ahead > 0:
            self.say(chat_id, "Files ahead of yours: {n}.", lang, n=ahead)

    def reject(self, chat_id, telegram_id, lang, text):
        with self.db() as db:
            started = core.note_bad_file(db, db.get(TelegramUser, telegram_id))
        self.say(chat_id, text, lang)
        if started:
            self.paused(
                chat_id, "Too many files that are not Android apps. You are paused for {time}.", started, lang
            )

    def paused(self, chat_id, text, length, lang):
        self.say(chat_id, text, lang, time=Translator(lang).t(length))

    # --- answering -------------------------------------------------------------------------

    def deliver(self):
        """Answer every waiting request whose check is ready."""
        with self.db() as db:
            waiting = [
                (r.id, r.chat_id, r.sample_id, r.filename, r.created_at, r.telegram_id)
                for r in db.scalars(select(TelegramRequest).where(TelegramRequest.status == "waiting"))
            ]
        for request_id, chat_id, sample_id, filename, created_at, telegram_id in waiting:
            with self.db() as db:
                result = core.state(db, db.get(Sample, sample_id), since=created_at)
                lang = db.get(TelegramUser, telegram_id).language
            if result == "pending":
                continue
            with self.db() as db:
                db.get(TelegramRequest, request_id).status = "sending"
            try:
                if result == "ready":
                    self.send_result(chat_id, sample_id, lang, filename)
                else:
                    self.say(
                        chat_id,
                        "Sorry, the check of <b>{name}</b> could not be completed. Please send the file again later.",
                        lang,
                        name=filename,
                    )
                status = "answered" if result == "ready" else "failed"
            except TelegramError:
                logger.exception("telegram_answer_failed")
                status = "waiting"  # Telegram unreachable: try again on the next round
            except Exception:
                logger.exception("telegram_answer_failed")
                status = "failed"
                try:
                    self.say(
                        chat_id,
                        "Sorry, the check of <b>{name}</b> could not be completed. Please send the file again later.",
                        lang,
                        name=filename,
                    )
                except TelegramError:
                    pass
            with self.db() as db:
                row = db.get(TelegramRequest, request_id)
                row.status = status
                row.answered_at = now() if status != "waiting" else None


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # its request log would show the token
    token = settings().telegram_bot_token.strip()
    if not token:
        logger.info("TELEGRAM_BOT_TOKEN is not set; the bot is not started")
        return
    api = TelegramAPI(token)
    bot = Bot(api)
    while True:  # Telegram or the network may be briefly unreachable at startup
        try:
            me = api.call("getMe")
            for code, commands in COMMANDS.items():
                extra = {} if code == "en" else {"language_code": code}
                api.call(
                    "setMyCommands", commands=[{"command": c, "description": d} for c, d in commands], **extra
                )
            break
        except TelegramError as exc:
            logger.warning("telegram_start_failed: %s; retrying in 15 s", exc)
            time.sleep(15)
    logger.info("bot started as @%s", me.get("username"))
    offset = None
    last_delivery = 0.0
    while True:
        try:
            updates = api.call(
                "getUpdates", offset=offset, timeout=10, allowed_updates=["message", "callback_query"]
            )
        except TelegramError as exc:
            logger.warning("telegram_poll_failed: %s", exc)
            time.sleep(5)
            updates = []
        for update in updates:
            offset = update["update_id"] + 1
            try:
                if update.get("message"):
                    bot.handle(update["message"])
                elif update.get("callback_query"):
                    bot.button(update["callback_query"])
            except Exception:
                logger.exception("telegram_update_failed")
        if time.monotonic() - last_delivery > 10:
            last_delivery = time.monotonic()
            try:
                bot.deliver()
            except Exception:
                logger.exception("telegram_delivery_failed")


if __name__ == "__main__":
    main()
