"""One-time: make a SEPARATE Telegram login for GitHub Actions and collect the secrets in secrets/actions.env.

Run it yourself in a terminal (you type the Telegram code there). Nothing is printed except status lines.
Then upload with:   gh secret set -f secrets/actions.env -R <you>/<repo>
Never paste the file's contents into a chat. Delete secrets/actions.env after uploading.
Run:  .venv/bin/python actions_login.py
"""
import asyncio
import os

from dotenv import dotenv_values
from telethon import TelegramClient
from telethon.sessions import StringSession
from telethon.tl.functions.channels import CreateChannelRequest

ROOT = os.path.dirname(os.path.abspath(__file__))
env = dotenv_values(os.path.join(ROOT, ".env"))
need = ["TG_API_ID", "TG_API_HASH"]
llm = [k for k in ("GEMINI_API_KEY", "OPENROUTER_API_KEY", "GROQ_API_KEY") if env.get(k)]
if any(not env.get(k) for k in need) or not llm:
    raise SystemExit("Run setup.py first (needs TG_API_ID, TG_API_HASH and an LLM key in .env)")


async def main():
    c = TelegramClient(StringSession(), int(env["TG_API_ID"]), env["TG_API_HASH"])
    await c.start(phone=env.get("TG_PHONE") or (lambda: input("Phone (+91...): ")))
    status = (env.get("STATUS_CHAT") or "").strip()
    if not status:
        r = await c.__call__(CreateChannelRequest(title="🤖 TDS P2 Agent", about="Private control room for the P2 agent", megagroup=True))
        status = f"-100{r.chats[0].id}"
        with open(os.path.join(ROOT, ".env"), "a") as f:
            f.write(f"\nSTATUS_CHAT={status}\n")
        print("Created the private status group '🤖 TDS P2 Agent'")
    out = {"TG_API_ID": env["TG_API_ID"], "TG_API_HASH": env["TG_API_HASH"], "TG_SESSION_STRING": c.session.save(),
           "STATUS_CHAT": status, "BOT_USERNAME": env.get("BOT_USERNAME") or "tdsiitmbot"}
    for k in llm + ["MODEL", "FALLBACK_MODELS"]:
        if env.get(k):
            out[k] = env[k]
    if env.get("GITHUB_LOGIN"):
        out["GH_LOGIN"] = env["GITHUB_LOGIN"]
    if env.get("GITHUB_TOKEN"):
        out["GH_PAT"] = env["GITHUB_TOKEN"]
    path = os.path.join(ROOT, "secrets", "actions.env")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.writelines(f"{k}={v}\n" for k, v in out.items())
    os.chmod(path, 0o600)
    await c.disconnect()
    print(f"Done. Keys written to {path}: {', '.join(out)}")
    print("Next: gh secret set -f secrets/actions.env -R <you>/<repo>   (then delete that file)")

asyncio.run(main())
