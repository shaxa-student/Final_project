"""DroidLens Telegram bot: users send an APK; one live progress message, then the plain answer with a PDF button.

Run with `python -m services.telegram.bot` (scripts/runtime.py starts it when
TELEGRAM_BOT_TOKEN is set). It uses long polling: it only connects out to Telegram, so the
computer needs no public address. All checking happens in the same system as the website
(services/telegram/core.py).
"""

import html
import logging
import os
import re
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
    "en": [
        ("status", "Check analysis progress"),
        ("start", "How to use the bot"),
        ("language", "Change language"),
    ],
    "uz": [
        ("status", "Tahlil holatini koʻrish"),
        ("start", "Botdan qanday foydalanish"),
        ("language", "Tilni oʻzgartirish"),
    ],
    "ru": [("status", "Ход анализа"), ("start", "Как пользоваться ботом"), ("language", "Сменить язык")],
}
HELP = "Send me an Android app file (.apk) and I will check whether it is dangerous. I answer in simple words; a full PDF report is one tap away. A check usually takes 5–10 minutes. You can also forward a file from another chat."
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


SHORT = {"uz": "🇺🇿 UZ", "ru": "🇷🇺 RU", "en": "🇬🇧 EN"}


def result_buttons(request_id, lang, expanded=False):
    """Under an answer: details on/off, the PDF, and the same answer in another language.

    callback_data is "r:<action>:<language>:<details shown 0|1>:<request id>" (at most 64 bytes).
    """
    t = Translator(lang)
    flag = "1" if expanded else "0"
    toggle = ("hide", "▴ " + t.t("Hide details")) if expanded else ("more", "🔍 " + t.t("More details"))
    return {
        "inline_keyboard": [
            [
                {"text": toggle[1], "callback_data": f"r:{toggle[0]}:{lang}:{flag}:{request_id}"},
                {"text": "📄 " + t.t("PDF report"), "callback_data": f"r:pdf:{lang}:{flag}:{request_id}"},
            ],
            [
                {
                    "text": label + (" ✓" if code == lang else ""),
                    "callback_data": f"r:lang:{code}:{flag}:{request_id}",
                }
                for code, label in SHORT.items()
            ],
        ]
    }


def card_buttons(request_id, lang, confirming=False):
    """Under a progress message: cancel, with a second tap to confirm."""
    t = Translator(lang)
    if confirming:
        row = [
            {"text": "✔ " + t.t("Yes, cancel"), "callback_data": "c:yes:" + request_id},
            {"text": "↩ " + t.t("Keep checking"), "callback_data": "c:no:" + request_id},
        ]
    else:
        row = [{"text": "✖ " + t.t("Cancel check"), "callback_data": "c:ask:" + request_id}]
    return {"inline_keyboard": [row]}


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
        self.cards: dict[str, str] = {}  # request id -> text last shown in its progress message
        self.pdfs: set[tuple[str, str]] = set()  # (request id, language) whose PDF was sent
        self.confirming: set[str] = set()  # progress messages asking "cancel the check?"

    # --- sending ---------------------------------------------------------------------------

    def say(self, chat_id, text, lang="en", markup=None, **values):
        message = Translator(lang).t(text)
        for key, value in values.items():
            message = message.replace("{" + key + "}", html.escape(str(value)))
        extra = {"reply_markup": markup} if markup else {}
        return self.api.call("sendMessage", chat_id=chat_id, text=message, parse_mode="HTML", **extra)

    def help(self, chat_id, lang):
        self.say(chat_id, HELP, lang, markup=change_button(lang))

    def drop(self, chat_id, message_id):
        """Remove a message of the bot (a finished progress message); failures do not matter."""
        if not message_id:
            return
        try:
            self.api.call("deleteMessage", chat_id=chat_id, message_id=message_id)
        except TelegramError:
            pass

    def result_text(self, request_id, lang, expanded=False):
        with self.db() as db:
            request = db.get(TelegramRequest, request_id)
            sample = db.get(Sample, request.sample_id)
            text = core.answer_text(db, sample, lang, request.filename)
            if expanded:
                text += "\n\n" + core.details_text(db, sample, lang)
        return text[:4000]

    def send_result(self, chat_id, request_id, sample_id, lang, filename, note=None):
        """The plain answer, with buttons for details, the PDF report and other languages."""
        text = self.result_text(request_id, lang)
        if note:
            text = f"<i>{html.escape(Translator(lang).t(note))}</i>\n\n" + text
        self.api.call(
            "sendMessage",
            chat_id=chat_id,
            text=text,
            parse_mode="HTML",
            reply_markup=result_buttons(request_id, lang),
        )

    def owned(self, query, request_id):
        """The request behind a button, only for the user who sent that file (groups)."""
        sender = (query.get("from") or {}).get("id")
        with self.db() as db:
            request = db.get(TelegramRequest, request_id)
            if not request or request.telegram_id != sender or not request.sample_id:
                return None
            return {"status": request.status, "sample_id": request.sample_id, "filename": request.filename}

    def result_button(self, query, action, lang, expanded, request_id):
        message = query.get("message") or {}
        chat_id = (message.get("chat") or {}).get("id")
        request = self.owned(query, request_id)
        if not request:
            with self.db() as db:
                own = db.get(TelegramUser, query["from"]["id"]).language
            self.api.call(
                "answerCallbackQuery",
                callback_query_id=query["id"],
                text=Translator(own).t("This report is no longer available. Please send the file again."),
            )
            return
        if action == "pdf":
            self.send_pdf(query, chat_id, message.get("message_id"), request_id, request, lang)
            return
        self.api.call("answerCallbackQuery", callback_query_id=query["id"])
        expanded = {"more": True, "hide": False}.get(action, expanded)
        try:
            self.api.call(
                "editMessageText",
                chat_id=chat_id,
                message_id=message.get("message_id"),
                text=self.result_text(request_id, lang, expanded),
                parse_mode="HTML",
                reply_markup=result_buttons(request_id, lang, expanded),
            )
        except TelegramError as exc:
            if "not modified" not in str(exc):
                raise

    def send_pdf(self, query, chat_id, message_id, request_id, request, lang):
        """Build the PDF report in this language and send it under the answer."""
        t = Translator(lang)
        if (request_id, lang) in self.pdfs:  # already sent (or a second tap while it was made)
            self.api.call("answerCallbackQuery", callback_query_id=query["id"])
            return
        self.pdfs.add((request_id, lang))
        self.api.call("answerCallbackQuery", callback_query_id=query["id"], text=t.t("Preparing the PDF…"))
        filename = request["filename"]
        try:
            self.api.call("sendChatAction", chat_id=chat_id, action="upload_document")
            pdf = core.report_pdf(self.db, request["sample_id"], lang, filename)
            with open(pdf, "rb") as stream:
                self.api.call(
                    "sendDocument",
                    files={
                        "document": (f"{Path(filename).stem[:60]}-DroidLens.pdf", stream, "application/pdf")
                    },
                    chat_id=str(chat_id),
                    reply_to_message_id=str(message_id or ""),
                    caption=t.t("Full report (for specialists)"),
                )
        except Exception:
            logger.exception("telegram_report_failed")
            self.pdfs.discard((request_id, lang))
            self.say(chat_id, "The PDF could not be created. Please try again later.", lang)

    def card_button(self, query, action, request_id):
        """Cancel a running check (asks once more before stopping it)."""
        message = query.get("message") or {}
        chat_id = (message.get("chat") or {}).get("id")
        request = self.owned(query, request_id)
        self.api.call("answerCallbackQuery", callback_query_id=query["id"])
        if not request or request["status"] != "waiting":
            return
        if action == "yes":
            with self.db() as db:
                row = db.get(TelegramRequest, request_id)
                core.cancel(db, row)
                lang = db.get(TelegramUser, row.telegram_id).language
            self.cards.pop(request_id, None)
            self.confirming.discard(request_id)
            text = Translator(lang).t("Check of <b>{name}</b> was cancelled.")
            self.api.call(
                "editMessageText",
                chat_id=chat_id,
                message_id=message.get("message_id"),
                text="✖ " + text.replace("{name}", html.escape(request["filename"])),
                parse_mode="HTML",
            )
            return
        if action == "ask":
            self.confirming.add(request_id)
        else:
            self.confirming.discard(request_id)
        self.refresh(request_id)

    # --- live progress ---------------------------------------------------------------------

    def card_text(self, filename, info, lang, started):
        """⏳ name / bar and percent / step / detail / elapsed time."""
        t = Translator(lang)
        filled = max(0, min(10, round(info["percent"] / 10)))
        lines = [
            f"⏳ <b>{html.escape(filename)}</b>",
            "",
            f"<code>{'▰' * filled}{'▱' * (10 - filled)}</code>  <b>{info['percent']}%</b>",
            f"<b>{html.escape(t.t(info['phase']))}</b>",
        ]
        detail = info.get("detail") or ""
        counted = re.match(r"^(\d+) of (\d+) checks processed$", detail)
        if counted:
            detail = t.t("{n} of {m} checks processed").replace("{n}", counted[1]).replace("{m}", counted[2])
        elif info.get("ahead"):
            detail = t.t("Files ahead of yours: {n}.").replace("{n}", str(info["ahead"]))
        else:
            detail = t.t(detail)
        if detail:
            lines.append(html.escape(detail))
        minutes = int((now() - core.aware(started)).total_seconds() // 60)
        lines += [
            "",
            "⏱ "
            + t.t("{n} min").replace("{n}", str(minutes))
            + " · "
            + html.escape(t.t("I will send the result here when it is ready.")),
        ]
        return "\n".join(lines)

    def refresh(self, request_id, fresh=False):
        """Show the current progress in the file's progress message: edit it, or send it anew."""
        with self.db() as db:
            request = db.get(TelegramRequest, request_id)
            info = core.progress(db, db.get(Sample, request.sample_id))
            lang = db.get(TelegramUser, request.telegram_id).language
            chat_id, filename, card, started = (
                request.chat_id,
                request.filename,
                request.card_message_id,
                request.created_at,
            )
        text = self.card_text(filename, info, lang, started)
        confirming = request_id in self.confirming
        buttons = card_buttons(request_id, lang, confirming)
        shown = text + ("?" if confirming else "")
        if card and not fresh:
            if self.cards.get(request_id) == shown:
                return
            try:
                self.api.call(
                    "editMessageText",
                    chat_id=chat_id,
                    message_id=card,
                    text=text,
                    parse_mode="HTML",
                    reply_markup=buttons,
                )
                self.cards[request_id] = shown
                return
            except TelegramError as exc:
                if "not modified" in str(exc):
                    self.cards[request_id] = shown
                    return
                logger.warning("telegram_progress_edit_failed")  # deleted by the user: send a new one
        if fresh:
            self.drop(chat_id, card)
        message = self.api.call(
            "sendMessage", chat_id=chat_id, text=text, parse_mode="HTML", reply_markup=buttons
        )
        self.cards[request_id] = shown
        with self.db() as db:
            db.get(TelegramRequest, request_id).card_message_id = (message or {}).get("message_id")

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
            try:
                self.document(chat_id, sender["id"], message["document"], lang)
            except Exception:
                logger.exception("telegram_intake_failed")
                self.say(
                    chat_id, "I could not confirm the check. Use /status before resending the file.", lang
                )
        else:
            self.help(chat_id, lang)

    def button(self, query):
        """A tap on an inline button: a language, or the PDF report of an answer."""
        sender = query.get("from") or {}
        data = query.get("data") or ""
        message = query.get("message") or {}
        chat_id = (message.get("chat") or {}).get("id")
        if not sender.get("id") or not chat_id or not data.startswith(("lang:", "pdf:", "r:", "c:")):
            return
        with self.db() as db:
            row = core.account(db, sender["id"], sender.get("language_code"))
            if core.blocked(row) or core.note_message(db, row):
                return
            choice = data[5:] if data.startswith("lang:") else None
            if choice in {"uz", "ru", "en"}:
                row.language = choice
            lang = row.language
        if data.startswith("pdf:"):  # answers sent before the details and language buttons
            data = f"r:pdf:{lang}:0:{data[4:]}"
        if data.startswith("r:"):
            parts = data.split(":", 4)
            if len(parts) == 5 and parts[1] in {"more", "hide", "pdf", "lang"} and parts[2] in SHORT:
                self.result_button(query, parts[1], parts[2], parts[3] == "1", parts[4])
            return
        if data.startswith("c:"):
            parts = data.split(":", 2)
            if len(parts) == 3 and parts[1] in {"ask", "yes", "no"}:
                self.card_button(query, parts[1], parts[2])
            return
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
        if name == "status":
            if chat_id != telegram_id:
                self.say(chat_id, "Please use /status in a private chat with me.", lang)
                return
            self.status(chat_id, telegram_id, lang)
        elif name in {"uz", "ru", "en"}:  # still accepted as a shortcut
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

    def status(self, chat_id, telegram_id, lang):
        """Not needed while the progress message updates itself; moves it to the bottom of the chat."""
        request_id = None
        with self.db() as db:
            request = db.scalar(
                select(TelegramRequest)
                .where(
                    TelegramRequest.telegram_id == telegram_id,
                    TelegramRequest.chat_id == chat_id,
                    TelegramRequest.status.in_(["waiting", "sending"]),
                )
                .order_by(TelegramRequest.created_at.desc())
                .limit(1)
            )
            item = request or core.last_submission(db, telegram_id)
            if not item:
                result = "none"
            else:
                sample_id, filename = item.sample_id, item.filename
                result = core.state(db, db.get(Sample, sample_id), since=item.created_at)
                if result != "failed" and not request:
                    # A website upload, or an interrupted one: give it a delivery address.
                    request = db.scalar(
                        select(TelegramRequest).where(
                            TelegramRequest.telegram_id == telegram_id, TelegramRequest.sample_id == sample_id
                        )
                    )
                    if not request:
                        request = TelegramRequest(
                            telegram_id=telegram_id, chat_id=chat_id, sample_id=sample_id, filename=filename
                        )
                        db.add(request)
                        db.flush()
                    request.chat_id = chat_id
                    if result == "ready":
                        request.status, request.answered_at = "answered", now()
                    else:
                        request.status = "waiting"
                    answered = result == "ready"
                else:
                    answered = False
                request_id = request.id if request else None
        if result == "none":
            self.say(chat_id, "No check found. Please send an APK.", lang)
        elif result == "failed":
            self.say(
                chat_id,
                "Sorry, the check of <b>{name}</b> could not be completed. Please send the file again later.",
                lang,
                name=filename,
            )
        elif answered:
            self.send_result(chat_id, request_id, sample_id, lang, filename)
        elif result == "ready":
            self.say(chat_id, "Preparing report", lang)
        else:
            self.refresh(request_id, fresh=True)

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
        # This message becomes the file's progress message, or is removed if no check starts.
        card = (
            self.say(chat_id, "📥 " + Translator(lang).t("Downloading your file from Telegram…"), lang) or {}
        ).get("message_id")
        handed = False
        root = config.storage_root
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, temp_name = tempfile.mkstemp(prefix="telegram-", dir=root)
        os.close(fd)
        temp = Path(temp_name)
        try:
            info = self.api.call("getFile", file_id=document["file_id"])
            self.api.call("sendChatAction", chat_id=chat_id, action="typing")
            self.api.download(info["file_path"], temp, limit)
            digest = core.sha256(temp)
            with self.db() as db:
                cached = core.ready_sample(db, digest)
                if cached:
                    request = TelegramRequest(
                        telegram_id=telegram_id,
                        chat_id=chat_id,
                        sample_id=cached.id,
                        filename=filename,
                        status="answered",
                        cached=True,
                        answered_at=now(),
                    )
                    db.add(request)
                    db.flush()
                    cached_id, request_id = cached.id, request.id
                else:
                    row = db.get(TelegramUser, telegram_id)
                    reason = core.refusal(db, row)
                    busy = core.busy(db)
                    cached_id = None
            if cached_id:
                self.drop(chat_id, card)
                handed = True
                self.send_result(
                    chat_id,
                    request_id,
                    cached_id,
                    lang,
                    filename,
                    note="This file was already checked. Here is the result.",
                )
                return
            if reason:
                with self.db() as db:
                    paused = core.note_refused(db, db.get(TelegramUser, telegram_id))
                self.drop(chat_id, card)
                handed = True
                if paused:
                    self.paused(
                        chat_id, "Too many files sent while waiting. You are paused for {time}.", paused, lang
                    )
                else:
                    self.say(chat_id, reason, lang, n=config.telegram_daily_limit)
                return
            if busy:
                self.drop(chat_id, card)
                handed = True
                self.say(chat_id, "The service is busy right now. Please try again in a few minutes.", lang)
                return
            handed = self.check(chat_id, telegram_id, temp, filename, lang, card)
        except TelegramError as exc:
            logger.warning("telegram_download_failed: %s", exc)
            self.drop(chat_id, card)
            handed = True
            self.say(chat_id, "I could not download this file from Telegram. Please send it again.", lang)
        finally:
            temp.unlink(missing_ok=True)
            if not handed:
                self.drop(chat_id, card)

    def check(self, chat_id, telegram_id, temp, filename, lang, card=None):
        """Start the check; the download message becomes its progress message. True if started."""
        from services.analysis.storage import store_file
        from services.analysis.submit import register_upload
        from services.worker import tasks

        try:
            values = store_file(temp, filename)
        except HTTPException:
            self.drop(chat_id, card)
            self.reject(chat_id, telegram_id, lang, "This file is not an Android app, so I cannot check it.")
            return True
        with self.db() as db:
            row = db.get(TelegramUser, telegram_id)
            sample, run, _ = register_upload(db, core.workspace(db).id, row.user_id, values, lang)
            request = TelegramRequest(
                telegram_id=telegram_id,
                chat_id=chat_id,
                sample_id=sample.id,
                filename=filename,
                card_message_id=card,
            )
            db.add(request)
            db.flush()
            run_id, queued = run.id, run.status == "queued"
            request_id = request.id
        if queued:
            tasks.dispatch(run_id)
        self.refresh(request_id)
        return True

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
        """Update every progress message; answer each request whose check is ready."""
        with self.db() as db:
            waiting = [
                (r.id, r.chat_id, r.sample_id, r.filename, r.created_at, r.telegram_id, r.card_message_id)
                for r in db.scalars(select(TelegramRequest).where(TelegramRequest.status == "waiting"))
            ]
        for request_id, chat_id, sample_id, filename, created_at, telegram_id, card in waiting:
            with self.db() as db:
                result = core.state(db, db.get(Sample, sample_id), since=created_at)
                lang = db.get(TelegramUser, telegram_id).language
            if result == "pending":
                try:
                    self.refresh(request_id)
                except TelegramError:
                    logger.warning("telegram_progress_failed")
                continue
            with self.db() as db:
                db.get(TelegramRequest, request_id).status = "sending"
            try:
                if result == "ready":
                    self.send_result(chat_id, request_id, sample_id, lang, filename)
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
            if status != "waiting":
                # The answer is a new message (so the user is notified); the progress one goes away.
                self.drop(chat_id, card)
                self.cards.pop(request_id, None)
            with self.db() as db:
                row = db.get(TelegramRequest, request_id)
                row.status = status
                row.answered_at = now() if status != "waiting" else None
                if status != "waiting":
                    row.card_message_id = None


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
        if time.monotonic() - last_delivery > 5:
            last_delivery = time.monotonic()
            try:
                bot.deliver()
            except Exception:
                logger.exception("telegram_delivery_failed")


if __name__ == "__main__":
    main()
