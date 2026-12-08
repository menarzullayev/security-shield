from datetime import datetime

import aiohttp

from security_shield.infrastructure.database import SessionLocal
from security_shield.infrastructure.persistence.crud import get_setting


async def send_telegram_alert(ip_address: str, fail_limit: int) -> None:
    db = SessionLocal()
    token = get_setting(db, "telegram_bot_token", "")
    chat_id = get_setting(db, "telegram_chat_id", "")
    db.close()

    if not token or not chat_id or token == "YOUR_BOT_TOKEN_HERE":
        return

    text = (
        f"🚨 <b>DIQQAT: Brute-Force Hujumi!</b> 🚨\n\n"
        f"🌐 <b>Bloklangan IP:</b> <code>{ip_address}</code>\n"
        f"🛡 <b>Qoida (Threshold):</b> >{fail_limit} xato urinishlar\n"
        f"⏱ <b>Vaqt:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"🔒 <b>Holat:</b> IP manzil mudofa devori orqali bloklandi."
    )

    api_url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = {"chat_id": chat_id, "text": text, "parse_mode": "HTML"}

    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(
                api_url, json=payload, timeout=aiohttp.ClientTimeout(total=5)
            ) as response:
                pass
    except Exception as e:
        import logging

        logging.getLogger(__name__).error(f"Failed to send telegram alert: {e}")
