"""One-time setup: store Telegram API credentials in .env and log in (YOU type the code, in this terminal).
Run:  .venv/bin/python setup.py     Never paste the login code or the session file anywhere else."""
import asyncio
import getpass
import os
import re

from telethon import TelegramClient

ROOT = os.path.dirname(os.path.abspath(__file__))
ENV = os.path.join(ROOT, ".env")
SEC = os.path.join(ROOT, "secrets")
os.makedirs(SEC, mode=0o700, exist_ok=True)


def read_env():
    d = {}
    if os.path.exists(ENV):
        for l in open(ENV, encoding="utf-8").read().splitlines():
            if "=" in l and not l.lstrip().startswith("#"):
                k, v = l.split("=", 1)
                d[k.strip()] = v.split("  #")[0].strip()
    return d


def put(key, val):
    txt = open(ENV, encoding="utf-8").read() if os.path.exists(ENV) else open(os.path.join(ROOT, ".env.example")).read()
    if re.search(rf"^{key}=.*$", txt, re.M):
        txt = re.sub(rf"^{key}=.*$", lambda m: f"{key}={val}", txt, flags=re.M)
    else:
        txt += f"\n{key}={val}\n"
    open(ENV, "w", encoding="utf-8").write(txt)
    os.chmod(ENV, 0o600)


env = read_env()
if not env.get("TG_API_ID"):
    put("TG_API_ID", input("TG_API_ID (my.telegram.org -> API development tools): ").strip())
if not env.get("TG_API_HASH"):
    put("TG_API_HASH", getpass.getpass("TG_API_HASH (hidden): ").strip())
if not env.get("TG_PHONE"):
    put("TG_PHONE", input("Phone with country code (+91...): ").strip())
if not (env.get("GEMINI_API_KEY") or env.get("OPENROUTER_API_KEY") or env.get("GROQ_API_KEY")):
    put("GEMINI_API_KEY", getpass.getpass("GEMINI_API_KEY from aistudio.google.com (hidden): ").strip())
env = read_env()


async def main():
    c = TelegramClient(os.path.join(SEC, "tg"), int(env["TG_API_ID"]), env["TG_API_HASH"])
    await c.start(phone=env["TG_PHONE"])          # prompts for the code / 2FA password in THIS terminal
    me = await c.get_me()
    print("Logged in as", me.first_name, "- session saved in secrets/ (keep it private)")
    await c.send_message("tdsiitmbot", "/start")
    print("Sent /start to @tdsiitmbot")
    await c.disconnect()

asyncio.run(main())
os.chmod(os.path.join(SEC, "tg.session"), 0o600)
