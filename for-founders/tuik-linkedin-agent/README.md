<p align="center">
  <img src="assets/icon.png" alt="LinkedIn Agent" width="120" />
</p>

<h1 align="center">✍️ LinkedIn Agent</h1>

<p align="center">
  <strong>Turn a 60-second Telegram voice note into a LinkedIn post that actually sounds like you.</strong><br/>
  Learns your real voice, pitches hooks first, designs optional visuals, and publishes only when you tap Approve.
</p>

<p align="center">
  <a href="#-what-it-does">What It Does</a> •
  <a href="#-handy-telegram-commands">Commands</a> •
  <a href="#-safety--ownership">Safety</a> •
  <a href="#-what-you-need">What You Need</a> •
  <a href="#-quick-setup">Quick Setup</a>
</p>

---

Most AI LinkedIn tools spit out the same cheesy hooks, fake inspiration, and corporate buzzwords that everyone scrolls right past. And you still end up paying $49 to $149 a month for a tool that makes you sound like a robot.

We built the **LinkedIn Agent** at [tuik.ai](https://tuik.ai) to feel like a real ghostwriter living inside your Telegram chat. Send a 60-second voice note after a client call, pick the opening hook you like best in one tap, optionally add a founder photo or clean infographic, and publish or schedule straight to LinkedIn only after you approve.

---

## 🧭 Quick Navigation

| I want to... | Go here |
|---|---|
| See everything the LinkedIn Agent can do | [What It Does](#-what-it-does) |
| Browse the one-tap Telegram commands | [Handy Telegram Commands](#-handy-telegram-commands) |
| Check publishing and privacy safety | [Safety & Ownership](#-safety--ownership) |
| See the accounts and server needed | [What You Need](#-what-you-need) |
| Install it on my own server | [Quick Setup](#-quick-setup) |

---

## Example in Telegram

<p align="center">
  <img src="../../assets/examples/linkedin-agent-telegram.jpg" alt="LinkedIn Agent in Telegram proposing two infographic concepts with one-tap choice buttons" width="320" />
</p>
<p align="center"><em>Proposing two infographic directions with one-tap approval buttons right inside Telegram.</em></p>

---

## ✨ What It Does

### 🎙️ Learns your real voice (and what you hate)
- **Starts with your own writing:** Paste up to 4 posts or articles you wrote, drop your LinkedIn profile link so it imports them for you, or do a quick 5-minute voice interview about your stories and opinions.
- **Anti-examples included:** Save up to 2 examples of styles you never want to sound like so the agent stays far away from cringe tones.
- **Zero robotic writing:** Every draft goes through a strict plain-English check before you ever see it, cutting out fake punchlines, corporate fluff, and telltale AI phrasing.

### 🗣️ 60-second voice note to finished post
- Hold the Telegram mic button while walking or right after a meeting and ramble through an idea, lesson, or customer story.
- The agent keeps your natural phrasing and real stakes instead of flattening it into generic advice.

### 🪝 Pick your favorite hook first
- Before writing a full post, the agent pitches **3 short opening hooks** with one-tap buttons (`Hook 1`, `Hook 2`, `Hook 3`, or `3 Fresh Hooks`).
- Tap the one that grabs you, and it drafts the full post around that angle.
- Drafts appear inside clean shaded cards in Telegram so the post copy is easy to read and review.

### 🎨 Optional founder photos and clean infographics
- **Credible visuals:** Add a realistic founder/business photo (using up to 10 reference photos of you or your brand) or turn a key idea into a crisp data infographic.
- **Keep it text-only whenever you want:** One tap switches between text-only, photo, or infographic, and approved visuals upload automatically when you publish.

### 📅 One-tap publishing, scheduling, and reminders
- Connect your LinkedIn personal profile or company page in one tap using [Zernio](https://zernio.link/marco-rodrigues).
- Links are automatically placed in the first comment instead of hurting post reach.
- Tap **Publish Now** or **Schedule Best Slot** when you are happy with the draft.
- Set up to 10 personal posting reminders with `/reminders` so you stay consistent without naggy alerts.

---

## 💬 Handy Telegram Commands

Chat naturally or tap a shortcut from the Telegram menu:

- `/style`: View or update your voice examples and anti-examples
- `/ideas`: Brainstorm fresh post angles or research trending posts in your niche
- `/drafts`: Review or continue posts in progress
- `/connect`: Link your LinkedIn profile or company page in one tap
- `/reminders`: Add, pause, or delete posting reminders
- `/credits`: Check your AI credit status
- `/keys`: View, add, or update your provider API keys
- `/new`: Start a fresh chat
- `/help`: Show the quick command guide

---

## 🛡️ Safety & Ownership

- **Nothing goes live without your tap:** Publishing, scheduling, or canceling a LinkedIn post always requires your explicit approval button first.
- **Strictly private:** Only your Telegram account can message the bot.
- **Isolated workspace:** Runs on your own server with no access to your private files, shell, or unrelated apps.
- **Zero monthly software fee from Tuik:** You own the agent, the voice profile, and your drafts.

---

## 🌍 Languages

Works in any language. Pick from 29 built-in languages during setup (or type any other language), and write or send voice notes in another language anytime.

---

## 🔑 What You Need

### Accounts (takes 3 minutes)
1. **[OpenRouter](https://openrouter.ai/settings/keys):** One key for writing, voice transcription, and optional post images.
2. **[treg.to](https://go.treg.to/marco):** Reads your LinkedIn profile to learn your voice and researches live LinkedIn posts in your space.
3. **[Zernio](https://zernio.link/marco-rodrigues):** Handles 1-tap LinkedIn sign-in, publishing, scheduling, and post stats.
4. **A Telegram account:** The guided setup creates your private Telegram bot in 1 tap via `@tuikmanagerbot` (or lets you paste an existing Telegram bot token).

### Server
Runs 24/7 on any Ubuntu or Debian Linux server. A starter **Contabo 12 GB VPS ($9/month)** is plenty:
- [12 GB VPS ($9/month)](https://www.kqzyfj.com/click-101540368-17323474)
- [Larger 24 GB VPS ($16.80/month)](https://www.dpbolvw.net/click-101540368-17165317)

---

## 🚀 Quick Setup

### One-command install (easiest)

```bash
curl -fsSL https://tuik.ai/install.sh | bash -s -- tuik-linkedin-agent
```

The installer walks you through entering your Telegram bot token and provider keys, starts the bot automatically, and prints your private Telegram chat link.

### Manual clone option

```bash
git clone https://github.com/Tuik-AI/tuik-agents-catalog.git
cd tuik-agents-catalog
bash install.sh --agent tuik-linkedin-agent
```

Open Telegram, tap `/start`, share up to 4 posts you have written (or your LinkedIn URL), send `/connect` to link your account, and record your first voice note. You can also add or update any provider key anytime right inside Telegram with `/keys`.

---

## 👋 Wrap-Up

We built the LinkedIn Agent at [tuik.ai](https://tuik.ai) so founders can show up consistently on LinkedIn in their real voice, without hiring a monthly ghostwriter or sounding like every other AI post in the feed.

---

[Back to Tuik Agents Catalog](../../README.md) · [LinkedIn Agent guide on tuik.ai](https://tuik.ai/agents/linkedin-agent) · [Compare LinkedIn Agent vs Taplio](https://tuik.ai/vs/taplio)
