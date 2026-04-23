"""
╔══════════════════════════════════════════════╗
║       DISCORD GUARDIAN - SECURITY BOT        ║
║     Anti-Nuke | Anti-Raid | Smart Shield     ║
╚══════════════════════════════════════════════╝
"""

import discord
from discord.ext import commands, tasks
import json
import os
import asyncio
from datetime import datetime, timedelta
from collections import defaultdict
import logging

# ─── Logging Setup ────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.FileHandler("guardian.log"),
        logging.StreamHandler()
    ]
)
log = logging.getLogger("Guardian")

# ─── Bot Configuration ────────────────────────
intents = discord.Intents.all()
bot = commands.Bot(command_prefix="!", intents=intents, help_command=None)

# ─── In-Memory Tracking (Anti-Nuke Engine) ────
action_log = defaultdict(list)   # user_id -> list of (action, timestamp)
warned_users = set()
TRUSTED_USERS = set()            # Bot owner + manually trusted users
WHITELIST = set()                # Whitelisted user IDs

# ─── Thresholds ───────────────────────────────
LIMITS = {
    "ban":            {"count": 3,  "window": 10},
    "kick":           {"count": 4,  "window": 10},
    "channel_delete": {"count": 3,  "window": 8},
    "channel_create": {"count": 5,  "window": 10},
    "role_delete":    {"count": 3,  "window": 8},
    "role_create":    {"count": 5,  "window": 10},
    "webhook_create": {"count": 3,  "window": 10},
    "mass_mention":   {"count": 10, "window": 5},
}

# ─── Config File ──────────────────────────────
CONFIG_FILE = "config.json"

def load_config():
    if os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE, "r") as f:
            return json.load(f)
    return {
        "log_channel_id": None,
        "owner_id": None,
        "alert_channel_id": None,
        "anti_nuke": True,
        "anti_raid": True,
        "anti_spam": True,
        "join_log": True,
    }

def save_config(data):
    with open(CONFIG_FILE, "w") as f:
        json.dump(data, f, indent=4)

config = load_config()

# ══════════════════════════════════════════════
#                  HELPERS
# ══════════════════════════════════════════════

def is_trusted(user_id: int) -> bool:
    return user_id in TRUSTED_USERS or user_id in WHITELIST

def is_owner(user_id: int) -> bool:
    return user_id == config.get("owner_id")

def record_action(user_id: int, action: str):
    """Record a suspicious action for a user."""
    now = datetime.utcnow()
    action_log[user_id].append((action, now))
    # Clean old entries
    action_log[user_id] = [
        (a, t) for a, t in action_log[user_id]
        if (now - t).total_seconds() < 60
    ]

def check_threshold(user_id: int, action: str) -> bool:
    """Returns True if user exceeded threshold for this action."""
    if action not in LIMITS:
        return False
    limit = LIMITS[action]
    now = datetime.utcnow()
    count = sum(
        1 for a, t in action_log[user_id]
        if a == action and (now - t).total_seconds() < limit["window"]
    )
    return count >= limit["count"]

async def send_alert(guild: discord.Guild, embed: discord.Embed):
    """Send alert to the configured log channel."""
    ch_id = config.get("alert_channel_id") or config.get("log_channel_id")
    if ch_id:
        ch = guild.get_channel(int(ch_id))
        if ch:
            try:
                await ch.send(embed=embed)
            except Exception:
                pass

async def punish_nuker(guild: discord.Guild, user: discord.Member, reason: str):
    """Remove all roles, kick, and alert."""
    if is_trusted(user.id):
        return

    log.warning(f"⚠️  NUKER DETECTED: {user} ({user.id}) | Reason: {reason}")

    # 1. Strip all roles
    try:
        await user.edit(roles=[], reason=f"[Guardian] Anti-Nuke: {reason}")
    except Exception as e:
        log.error(f"Could not strip roles: {e}")

    # 2. Kick
    try:
        await guild.kick(user, reason=f"[Guardian] Anti-Nuke: {reason}")
    except Exception as e:
        log.error(f"Could not kick: {e}")

    # 3. Alert embed
    embed = discord.Embed(
        title="🚨 NUKER DETECTED & REMOVED",
        color=0xFF0000,
        timestamp=datetime.utcnow()
    )
    embed.add_field(name="User", value=f"{user} (`{user.id}`)", inline=False)
    embed.add_field(name="Reason", value=reason, inline=False)
    embed.add_field(name="Action Taken", value="✅ Roles stripped\n✅ User kicked", inline=False)
    embed.set_thumbnail(url=user.display_avatar.url)
    await send_alert(guild, embed)

# ══════════════════════════════════════════════
#               BOT EVENTS
# ══════════════════════════════════════════════

@bot.event
async def on_ready():
    global config
    config = load_config()
    log.info(f"✅ Guardian Bot online as {bot.user}")
    log.info(f"🛡️  Protecting {len(bot.guilds)} server(s)")
    await bot.change_presence(
        activity=discord.Activity(
            type=discord.ActivityType.watching,
            name="🛡️ Protecting Server"
        )
    )

# ══════════════════════════════════════════════
#          ANTI-NUKE: MASS BAN DETECTION
# ══════════════════════════════════════════════

@bot.event
async def on_member_ban(guild: discord.Guild, user: discord.User):
    if not config.get("anti_nuke"):
        return

    await asyncio.sleep(0.5)
    async for entry in guild.audit_logs(action=discord.AuditLogAction.ban, limit=1):
        perp = entry.user
        if perp.id == bot.user.id or is_trusted(perp.id):
            return
        record_action(perp.id, "ban")
        if check_threshold(perp.id, "ban"):
            member = guild.get_member(perp.id)
            if member:
                await punish_nuker(guild, member, f"Mass ban detected (rapid banning of members)")

# ══════════════════════════════════════════════
#       ANTI-NUKE: MASS KICK DETECTION
# ══════════════════════════════════════════════

@bot.event
async def on_member_remove(guild: discord.Guild, member: discord.Member):
    if not config.get("anti_nuke"):
        return

    await asyncio.sleep(0.5)
    async for entry in guild.audit_logs(action=discord.AuditLogAction.kick, limit=1):
        if (datetime.utcnow() - entry.created_at.replace(tzinfo=None)).total_seconds() > 3:
            break
        perp = entry.user
        if perp.id == bot.user.id or is_trusted(perp.id):
            return
        record_action(perp.id, "kick")
        if check_threshold(perp.id, "kick"):
            kicker = guild.get_member(perp.id)
            if kicker:
                await punish_nuker(guild, kicker, "Mass kick detected")

# ══════════════════════════════════════════════
#    ANTI-NUKE: CHANNEL DELETE/CREATE
# ══════════════════════════════════════════════

@bot.event
async def on_guild_channel_delete(channel):
    if not config.get("anti_nuke"):
        return

    guild = channel.guild
    await asyncio.sleep(0.5)
    async for entry in guild.audit_logs(action=discord.AuditLogAction.channel_delete, limit=1):
        perp = entry.user
        if perp.id == bot.user.id or is_trusted(perp.id):
            return
        record_action(perp.id, "channel_delete")
        if check_threshold(perp.id, "channel_delete"):
            member = guild.get_member(perp.id)
            if member:
                await punish_nuker(guild, member, "Mass channel deletion detected")

@bot.event
async def on_guild_channel_create(channel):
    if not config.get("anti_nuke"):
        return

    guild = channel.guild
    await asyncio.sleep(0.5)
    async for entry in guild.audit_logs(action=discord.AuditLogAction.channel_create, limit=1):
        perp = entry.user
        if perp.id == bot.user.id or is_trusted(perp.id):
            return
        record_action(perp.id, "channel_create")
        if check_threshold(perp.id, "channel_create"):
            member = guild.get_member(perp.id)
            if member:
                await punish_nuker(guild, member, "Mass channel creation detected (spam/nuke)")

# ══════════════════════════════════════════════
#       ANTI-NUKE: ROLE DELETE/CREATE
# ══════════════════════════════════════════════

@bot.event
async def on_guild_role_delete(role):
    if not config.get("anti_nuke"):
        return

    guild = role.guild
    await asyncio.sleep(0.5)
    async for entry in guild.audit_logs(action=discord.AuditLogAction.role_delete, limit=1):
        perp = entry.user
        if perp.id == bot.user.id or is_trusted(perp.id):
            return
        record_action(perp.id, "role_delete")
        if check_threshold(perp.id, "role_delete"):
            member = guild.get_member(perp.id)
            if member:
                await punish_nuker(guild, member, "Mass role deletion detected")

@bot.event
async def on_guild_role_create(role):
    if not config.get("anti_nuke"):
        return

    guild = role.guild
    await asyncio.sleep(0.5)
    async for entry in guild.audit_logs(action=discord.AuditLogAction.role_create, limit=1):
        perp = entry.user
        if perp.id == bot.user.id or is_trusted(perp.id):
            return
        record_action(perp.id, "role_create")
        if check_threshold(perp.id, "role_create"):
            member = guild.get_member(perp.id)
            if member:
                await punish_nuker(guild, member, "Mass role creation detected")

# ══════════════════════════════════════════════
#        ANTI-SPAM: MESSAGE MONITORING
# ══════════════════════════════════════════════

spam_tracker = defaultdict(list)  # user_id -> [timestamps]

@bot.event
async def on_message(message):
    if message.author.bot:
        return
    if not message.guild:
        return
    if is_trusted(message.author.id):
        await bot.process_commands(message)
        return

    # Anti-spam: 5 messages in 3 seconds
    if config.get("anti_spam"):
        uid = message.author.id
        now = datetime.utcnow()
        spam_tracker[uid].append(now)
        spam_tracker[uid] = [t for t in spam_tracker[uid] if (now - t).total_seconds() < 3]

        if len(spam_tracker[uid]) >= 5:
            try:
                await message.author.timeout(timedelta(minutes=5), reason="[Guardian] Spam detected")
                embed = discord.Embed(
                    title="🔇 Spammer Muted",
                    description=f"{message.author.mention} muted for 5 minutes (spam)",
                    color=0xFFA500,
                    timestamp=now
                )
                await send_alert(message.guild, embed)
                spam_tracker[uid].clear()
            except Exception:
                pass

        # Mass mention detection
        if len(message.mentions) >= LIMITS["mass_mention"]["count"]:
            try:
                await message.delete()
                await message.author.timeout(timedelta(minutes=10), reason="[Guardian] Mass mention")
                embed = discord.Embed(
                    title="📢 Mass Mention Blocked",
                    description=f"{message.author.mention} timed out for mass mentioning",
                    color=0xFF6600,
                    timestamp=now
                )
                await send_alert(message.guild, embed)
            except Exception:
                pass

    await bot.process_commands(message)

# ══════════════════════════════════════════════
#         ANTI-RAID: JOIN MONITORING
# ══════════════════════════════════════════════

join_tracker = []  # list of join timestamps

@bot.event
async def on_member_join(member: discord.Member):
    if not config.get("anti_raid"):
        return

    now = datetime.utcnow()
    join_tracker.append(now)

    # Keep only last 30 seconds of joins
    recent = [t for t in join_tracker if (now - t).total_seconds() < 30]
    join_tracker.clear()
    join_tracker.extend(recent)

    # If 10+ joins in 30 seconds = raid
    if len(recent) >= 10:
        embed = discord.Embed(
            title="⚠️ RAID DETECTED",
            description=f"**{len(recent)} members joined in 30 seconds!**\nConsider enabling verification or locking the server.",
            color=0xFF0000,
            timestamp=now
        )
        embed.add_field(name="Latest Joiner", value=f"{member.mention} (`{member.id}`)")
        embed.add_field(name="Account Created", value=member.created_at.strftime("%Y-%m-%d"))
        await send_alert(member.guild, embed)

    # New account warning (< 7 days old)
    account_age = (now - member.created_at.replace(tzinfo=None)).days
    if account_age < 7 and config.get("join_log"):
        embed = discord.Embed(
            title="🆕 New Account Joined",
            description=f"{member.mention} joined with a **{account_age} day old account**",
            color=0xFFFF00,
            timestamp=now
        )
        embed.set_thumbnail(url=member.display_avatar.url)
        await send_alert(member.guild, embed)

# ══════════════════════════════════════════════
#              COMMANDS
# ══════════════════════════════════════════════

def owner_only():
    async def predicate(ctx):
        if not is_owner(ctx.author.id):
            await ctx.send("❌ Sirf **Bot Owner** ye command use kar sakta hai.")
            return False
        return True
    return commands.check(predicate)

@bot.command(name="setup")
@owner_only()
async def setup_cmd(ctx, log_channel: discord.TextChannel = None):
    """Initial setup: !setup #channel"""
    config["owner_id"] = ctx.author.id
    config["alert_channel_id"] = log_channel.id if log_channel else ctx.channel.id
    save_config(config)

    embed = discord.Embed(
        title="✅ Guardian Bot Setup Complete",
        color=0x00FF88,
        timestamp=datetime.utcnow()
    )
    embed.add_field(name="Owner", value=ctx.author.mention, inline=True)
    embed.add_field(name="Alert Channel", value=log_channel.mention if log_channel else ctx.channel.mention, inline=True)
    embed.add_field(name="Anti-Nuke", value="✅ Active", inline=True)
    embed.add_field(name="Anti-Raid", value="✅ Active", inline=True)
    embed.add_field(name="Anti-Spam", value="✅ Active", inline=True)
    await ctx.send(embed=embed)

@bot.command(name="trust")
@owner_only()
async def trust_cmd(ctx, member: discord.Member):
    """Whitelist a user: !trust @user"""
    TRUSTED_USERS.add(member.id)
    await ctx.send(f"✅ **{member}** ko trusted list mein add kar diya gaya.")

@bot.command(name="untrust")
@owner_only()
async def untrust_cmd(ctx, member: discord.Member):
    """Remove from whitelist: !untrust @user"""
    TRUSTED_USERS.discard(member.id)
    await ctx.send(f"🚫 **{member}** ko trusted list se hata diya gaya.")

@bot.command(name="status")
async def status_cmd(ctx):
    """Check bot protection status"""
    embed = discord.Embed(
        title="🛡️ Guardian Bot — Status",
        color=0x00AAFF,
        timestamp=datetime.utcnow()
    )
    embed.add_field(name="Anti-Nuke",  value="✅ ON" if config.get("anti_nuke")  else "❌ OFF", inline=True)
    embed.add_field(name="Anti-Raid",  value="✅ ON" if config.get("anti_raid")  else "❌ OFF", inline=True)
    embed.add_field(name="Anti-Spam",  value="✅ ON" if config.get("anti_spam")  else "❌ OFF", inline=True)
    embed.add_field(name="Join Log",   value="✅ ON" if config.get("join_log")   else "❌ OFF", inline=True)
    embed.add_field(name="Trusted Users", value=str(len(TRUSTED_USERS)), inline=True)
    await ctx.send(embed=embed)

@bot.command(name="toggle")
@owner_only()
async def toggle_cmd(ctx, feature: str):
    """Toggle a feature: !toggle anti_nuke / anti_raid / anti_spam / join_log"""
    valid = ["anti_nuke", "anti_raid", "anti_spam", "join_log"]
    if feature not in valid:
        await ctx.send(f"❌ Valid features: `{'`, `'.join(valid)}`")
        return
    config[feature] = not config.get(feature, True)
    save_config(config)
    state = "✅ ON" if config[feature] else "❌ OFF"
    await ctx.send(f"🔄 `{feature}` ab **{state}** hai.")

@bot.command(name="nukelogs")
@owner_only()
async def nukelogs_cmd(ctx):
    """Show recent suspicious activity"""
    if not action_log:
        await ctx.send("✅ Koi suspicious activity nahi mili.")
        return

    embed = discord.Embed(title="📋 Recent Suspicious Activity", color=0xFF4444)
    for uid, actions in list(action_log.items())[:5]:
        member = ctx.guild.get_member(uid)
        name = str(member) if member else f"ID: {uid}"
        summary = {}
        for a, _ in actions:
            summary[a] = summary.get(a, 0) + 1
        detail = "\n".join(f"• {k}: {v}" for k, v in summary.items())
        embed.add_field(name=name, value=detail or "—", inline=False)
    await ctx.send(embed=embed)

@bot.command(name="lockdown")
@owner_only()
async def lockdown_cmd(ctx):
    """Emergency: lock all channels"""
    count = 0
    for channel in ctx.guild.text_channels:
        try:
            overwrite = channel.overwrites_for(ctx.guild.default_role)
            overwrite.send_messages = False
            await channel.set_permissions(ctx.guild.default_role, overwrite=overwrite)
            count += 1
        except Exception:
            pass
    await ctx.send(f"🔒 **Emergency Lockdown!** {count} channels lock kar diye gaye.")

@bot.command(name="unlock")
@owner_only()
async def unlock_cmd(ctx):
    """Unlock all channels"""
    count = 0
    for channel in ctx.guild.text_channels:
        try:
            overwrite = channel.overwrites_for(ctx.guild.default_role)
            overwrite.send_messages = None
            await channel.set_permissions(ctx.guild.default_role, overwrite=overwrite)
            count += 1
        except Exception:
            pass
    await ctx.send(f"🔓 **Lockdown lifted!** {count} channels unlock ho gaye.")

@bot.command(name="help")
async def help_cmd(ctx):
    embed = discord.Embed(
        title="🛡️ Guardian Bot — Commands",
        description="Tumhara intelligent server security bot",
        color=0x00AAFF
    )
    embed.add_field(name="!setup [#channel]",  value="Bot setup karo", inline=False)
    embed.add_field(name="!trust @user",        value="User ko whitelist karo", inline=False)
    embed.add_field(name="!untrust @user",      value="Whitelist se hatao", inline=False)
    embed.add_field(name="!status",             value="Protection status dekho", inline=False)
    embed.add_field(name="!toggle [feature]",   value="Feature on/off karo", inline=False)
    embed.add_field(name="!nukelogs",           value="Suspicious activity dekho", inline=False)
    embed.add_field(name="!lockdown",           value="Emergency sab channels lock", inline=False)
    embed.add_field(name="!unlock",             value="Channels unlock karo", inline=False)
    await ctx.send(embed=embed)

# ══════════════════════════════════════════════
#                   RUN
# ══════════════════════════════════════════════

if __name__ == "__main__":
    TOKEN = os.getenv("DISCORD_TOKEN")
    if not TOKEN:
        print("❌ ERROR: DISCORD_TOKEN environment variable set nahi hai!")
        print("   Windows: set DISCORD_TOKEN=your_token_here")
        print("   Linux:   export DISCORD_TOKEN=your_token_here")
        exit(1)
    bot.run(TOKEN)
