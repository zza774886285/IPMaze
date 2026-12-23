#!/usr/bin/env python3
"""Translate frontend/src/i18n/locales/en/*.json into locales/zh/*.json.

Uses an OpenAI-compatible chat endpoint. Progress is cached in a JSON file so
runs can be resumed after a failure; a failed string keeps its English text.

    python3 tools/zh-translate/translate.py [namespace ...]
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import sys
from pathlib import Path

import httpx

REPO = Path(__file__).resolve().parents[2]
LOCALES = REPO / "frontend/src/i18n/locales"
CACHE = Path(__file__).resolve().parent / ".cache.json"

BASE_URL = os.environ.get("ZH_API_BASE", "https://sub-zl.ap-sub.top/v1")
MODEL = os.environ.get("ZH_MODEL", "deepseek-v4.1-flash")
CONCURRENCY = int(os.environ.get("ZH_CONCURRENCY", "4"))
BATCH = int(os.environ.get("ZH_BATCH", "50"))

GLOSSARY = """| English | 简体中文 |
| VLAN, DHCP, VIP, SSID, LAG, MAC, IP, CIDR, PoE, SFP, RJ45, VM, API, MFA, TOTP, OIDC, Wi-Fi, uplink, overlay, speedtest, token, admin, manager, viewer, bond, bridge, mesh | keep as is |
| workspace (also tenant) | 工作区 |
| Personal (workspace) | 个人 |
| site | 站点 |
| network | 网络 |
| subnet | 子网 |
| host | 主机 |
| appliance (switch, router, AP) | 设备 |
| access point | 接入点 |
| interface | 接口 |
| port | 端口 |
| front panel | 面板 |
| cable / cabled | 线缆 / 已连线 |
| gateway | 网关 |
| address | 地址 |
| reservation / reserved | 预留 / 已预留 |
| free / used | 空闲 / 已占用 |
| next free | 下一个空闲 |
| DHCP pool / lease | DHCP 池 / 租约 |
| label | 标签 |
| cluster | 集群 |
| node | 节点 |
| placement | 部署位置 |
| physical / virtual | 物理 / 虚拟 |
| gaps (incomplete records) | 缺口 |
| not recorded | 未记录 |
| management IP | 管理 IP |
| site VPN | 站点 VPN |
| routing peer | 路由对端 |
| range (a mesh's CIDR) | 范围 |
| exposed (a mesh advertises it) | 已通告 |
| entry (named exposed CIDR) | 条目 |
| sign in / sign out | 登录 / 退出登录 |
| settings | 设置 |
| backup / restore | 备份 / 恢复 |
| member | 成员 |
| audit log | 审计日志 |"""

SYSTEM = (
    "You translate a self-hosted IP address management web UI (IPMaze) into "
    "Simplified Chinese (简体中文).\n"
    "You receive a JSON object whose values are English UI strings. Return ONE "
    "JSON object with the same keys and the translated values, nothing else.\n"
    "Rules:\n"
    "- Never change the keys or the JSON shape.\n"
    "- Keep placeholders like {{count}}, {{peer}} and markup like <mono>, "
    "</mono>, <b>, <anchor>, <chip/> untouched and in place.\n"
    "- UI style: concise noun phrases, no trailing period, respect the "
    "Chinese word order.\n"
    "- Do not translate identifiers, hostnames, CIDRs, MAC addresses, units "
    "(MB/s, ms, GB) or product names.\n"
    "- Plural keys (ending _one/_other) are separate keys; translate each.\n"
    "- Follow this glossary exactly:\n" + GLOSSARY
)

PH = re.compile(r"\{\{[^{}]+\}\}")
TAG = re.compile(r"</?[A-Za-z][A-Za-z0-9-]*\s*/?>")


def flatten(obj, prefix=""):
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(flatten(v, f"{prefix}/{k}" if prefix else k))
    else:
        out.append((prefix, str(obj)))
    return out


def unflatten(pairs):
    root: dict = {}
    for path, value in pairs:
        cur = root
        parts = path.split("/")
        for p in parts[:-1]:
            cur = cur.setdefault(p, {})
        cur[parts[-1]] = value
    return root


def parse_pairs(txt: str) -> dict[str, str]:
    """Read the model's reply: strict JSON, else a tolerant key->value scan.

    The model occasionally drops the quotes around a numeric key
    (`13: "1 行"`), which strict JSON rejects.
    """
    txt = re.sub(r"^```(?:json)?\s*|\s*```$", "", txt.strip())
    try:
        parsed = json.loads(txt)
        if isinstance(parsed, dict):
            return {str(k): str(v) for k, v in parsed.items()}
    except ValueError:
        pass
    out: dict[str, str] = {}
    for k, v in re.findall(r'"(\d+)"\s*:\s*"((?:[^"\\]|\\.)*)"', txt):
        try:
            out[k] = json.loads(f'"{v}"')
        except ValueError:
            out[k] = v
    return out


def bad_placeholders(src: str, dst: str) -> bool:
    return sorted(PH.findall(src)) != sorted(PH.findall(dst)) or sorted(
        TAG.findall(src)
    ) != sorted(TAG.findall(dst))


def api_key() -> str:
    """Read the chat key: ZH_API_KEY, else the Hermes model key.

    Hermes stores `${VAR}` in config.yaml and the value in .env, which the
    gateway passes to its own processes but not to a plain shell.
    """
    for env in (os.environ.get("ZH_API_KEY"), os.environ.get("DEEPSEEK_API_KEY")):
        if env:
            return env
    text = Path("/opt/data/config.yaml").read_text()
    m = re.search(r"^model:\n(?:.*\n)*?\s+api_key:\s*(\S+)\s*$", text, re.M)
    if not m:
        raise SystemExit("no API key: set ZH_API_KEY")
    val = m.group(1).strip("'\"")
    ref = re.fullmatch(r"\$\{([A-Za-z0-9_]+)\}", val)
    if ref:
        name = ref.group(1)
        env_file = Path("/opt/data/.env")
        if env_file.exists():
            for line in env_file.read_text().splitlines():
                k, _, v = line.partition("=")
                if k.strip() == name:
                    return v.strip().strip("'\"")
        raise SystemExit(f"{name} not found in /opt/data/.env")
    return val


class Translator:
    def __init__(self, key: str):
        self.key = key
        self.client = httpx.AsyncClient(timeout=180)
        self.sem = asyncio.Semaphore(CONCURRENCY)

    async def _ask(self, payload: dict[str, str]) -> dict[str, str]:
        body = {
            "model": MODEL,
            "temperature": 0.15,
            # The model otherwise spends most of its budget on reasoning
            # tokens (15 s vs 4 s per call, for a translation that needs none).
            "reasoning_effort": "none",
            "messages": [
                {"role": "system", "content": SYSTEM},
                {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
            ],
        }
        async with self.sem:
            for attempt in range(4):
                try:
                    r = await self.client.post(
                        f"{BASE_URL}/chat/completions",
                        headers={"Authorization": f"Bearer {self.key}"},
                        json=body,
                    )
                    if r.status_code == 200:
                        txt = r.json()["choices"][0]["message"]["content"]
                        parsed = parse_pairs(txt)
                        if parsed:
                            return parsed
                        raise ValueError("not a JSON object")
                    if r.status_code in (429, 500, 502, 503, 504):
                        await asyncio.sleep(3 * (attempt + 1))
                        continue
                    raise RuntimeError(f"HTTP {r.status_code}: {r.text[:200]}")
                except (httpx.HTTPError, ValueError, KeyError) as exc:
                    if attempt == 3:
                        print(f"  ! give up batch: {exc}", flush=True)
                        return {}
                    await asyncio.sleep(3 * (attempt + 1))
        return {}

    async def batch(self, items: list[tuple[str, str]]) -> dict[str, str]:
        src = {str(i): text for i, (_, text) in enumerate(items)}
        got = await self._ask(src)
        result = {}
        for i, (path, text) in enumerate(items):
            zh = got.get(str(i))
            if not zh or bad_placeholders(text, zh):
                result[path] = None
            else:
                result[path] = zh
        return result

    async def close(self):
        await self.client.aclose()


async def run(namespaces: list[str]) -> None:
    cache = json.loads(CACHE.read_text()) if CACHE.exists() else {}
    tr = Translator(api_key())
    try:
        for ns in namespaces:
            en = json.loads((LOCALES / "en" / f"{ns}.json").read_text())
            pairs = flatten(en)
            todo = [(p, t) for p, t in pairs if f"{ns}|{p}" not in cache]
            batches = [todo[i : i + BATCH] for i in range(0, len(todo), BATCH)]
            print(f"{ns}: {len(pairs)} strings, {len(todo)} to translate", flush=True)

            async def one(b):
                res = await tr.batch(b)
                for path, zh in res.items():
                    if zh is not None:
                        cache[f"{ns}|{path}"] = zh
                CACHE.write_text(json.dumps(cache, ensure_ascii=False, indent=0))

            for i in range(0, len(batches), 6):
                await asyncio.gather(*(one(b) for b in batches[i : i + 6]))
                print(f"  {ns}: {min(i + 6, len(batches))}/{len(batches)} batches", flush=True)

            # retry whatever is still missing, one string at a time
            missing = [(p, t) for p, t in pairs if f"{ns}|{p}" not in cache]
            for p, t in missing:
                got = await tr.batch([(p, t)])
                if got.get(p):
                    cache[f"{ns}|{p}"] = got[p]
            CACHE.write_text(json.dumps(cache, ensure_ascii=False, indent=0))

            left = [p for p, _ in pairs if f"{ns}|{p}" not in cache]
            if left:
                print(f"  ! {ns}: {len(left)} strings kept English: {left[:5]}", flush=True)
            out = unflatten([(p, cache.get(f"{ns}|{p}", t)) for p, t in pairs])
            dst = LOCALES / "zh" / f"{ns}.json"
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
            print(f"  wrote {dst.relative_to(REPO)}", flush=True)
    finally:
        await tr.close()


if __name__ == "__main__":
    names = sys.argv[1:] or sorted(
        p.stem for p in (LOCALES / "en").glob("*.json")
    )
    asyncio.run(run(names))
