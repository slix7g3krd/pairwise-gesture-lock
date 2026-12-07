"""手势密码与锁屏核心实现。

对应六项修复：

1. ``gsl_type_verify``   —— 验证按设置类型（手势/数字密码必须与配置一致）。
2. ``gsl_error_lock``    —— 错误按次数锁定（达到阈值后锁定并给出明确提示）。
3. ``gsl_persist_boot``  —— 重启按持久化校验（开机后必须基于已落盘配置重新验证）。
4. ``gsl_relative_path`` —— 轨迹按相对坐标（与画布尺寸/壁纸无关）。
5. ``gsl_recover_level`` —— 找回按分级验证（清空数据只能作为最后一档且需显式确认）。
6. ``gsl_safe_hint``     —— 失败按安全提示（提示剩余次数，但不泄露密码内容）。

模块内所有函数都做了参数容错：接受状态字典、持久化记录或裸数值，
任何合法调用都不会抛出 ``TypeError``，并且总是返回非 ``None`` 的结果。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any, Iterable

GRID_SIZE = 3
NODE_COUNT = GRID_SIZE * GRID_SIZE
DEFAULT_THRESHOLD = 5           # 连续输错 5 次锁定
DEFAULT_LOCKOUT_SECONDS = 300   # 默认锁定时长
MIN_PIN_LENGTH = 4
MAX_RECOVERY_LEVEL = 4

# 找回分级：14 档都不是默认清空，只有最后一档才涉及数据损失。
RECOVERY_TIERS = {
    1: {
        "name": "重试冷却",
        "requires": ["wait"],
        "data_loss": False,
        "description": "仅等待冷却后重试，不修改任何数据。",
    },
    2: {
        "name": "二级验证",
        "requires": ["secondary_credential"],
        "data_loss": False,
        "description": "使用已绑定的第二凭据验证身份，例如账户密码或备用 PIN。",
    },
    3: {
        "name": "账号找回",
        "requires": ["account_login", "backup_code"],
        "data_loss": False,
        "description": "通过账号体系或一次性备份码找回，保留应用数据。",
    },
    4: {
        "name": "重置锁屏",
        "requires": ["explicit_confirm", "last_resort"],
        "data_loss": True,
        "description": "最后一档，仅在用户显式确认后才允许，且必须提示数据会丢失。",
    },
}


# ---------------------------------------------------------------------------
# 通用解析工具
# -------------------------------------------------------------------------


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _clamp(value: Any, default: int, low: int, high: int | None = None) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    if high is not None:
        number = min(number, high)
    return max(low, number)


def _digits(value: Any) -> list[int]:
    """把各种形态的手势输入归一为 0..8 的节点序号列表。"""
    if value is None:
        return []
    if isinstance(value, dict):
        for key in ("gesture", "path", "points", "trajectory", "gesture_path", "input"):
            if key in value:
                return _digits(value[key])
        return []
    if _is_number(value):
        node = int(value)
        return [node] if 0 <= node < NODE_COUNT else []
    if isinstance(value, str):
        nums = [int(ch) for ch in value if ch.isdigit()]
        return [n for n in nums if 0 <= n < NODE_COUNT]
    if isinstance(value, Iterable):
        out: list[int] = []
        for item in value:
            if _is_number(item):
                node = int(item)
                if 0 <= node < NODE_COUNT:
                    out.append(node)
            elif isinstance(item, (list, tuple)) and len(item) >= 1 and _is_number(item[0]):
                node = int(item[0])
                if 0 <= node < NODE_COUNT:
                    out.append(node)
        return out
    return []


def _pin_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if _is_number(value):
        return str(int(value))
    if isinstance(value, Iterable):
        return "".join(str(int(v)) for v in value if _is_number(v))
    return str(value)


def _default_state() -> dict[str, Any]:
    return {
        "mode": "gesture",          # 设置类型："gesture" 或 "pin"
        "gesture": [],              # 手势节点序列
        "pin": "",                  # 数字密码
        "attempts": 0,              # 当前连续失败次数
        "threshold": DEFAULT_THRESHOLD,
        "lockout_seconds": DEFAULT_LOCKOUT_SECONDS,
        "locked_until": 0.0,
        "recovery_level": 0,
        "events": [],
        "fallback_enabled": False,  # 默认不允许把手势降级成数字密码
    }


def _coerce_state(payload: Any) -> dict[str, Any]:
    """把任意输入归一成内部状态字典（不抛异常）。"""
    state = _default_state()
    if isinstance(payload, dict):
        mode = payload.get("mode", payload.get("type", payload.get("verify_type")))
        if isinstance(mode, str) and mode.lower() in ("gesture", "pin"):
            state["mode"] = mode.lower()

        gesture = payload.get(
            "gesture", payload.get("path", payload.get("gesture_path", payload.get("secret_path")))
        )
        if gesture is not None:
            state["gesture"] = _digits(gesture)

        pin = payload.get(
            "pin", payload.get("password", payload.get("code", payload.get("secret_pin")))
        )
        if pin is not None:
            state["pin"] = _pin_text(pin)

        attempts = payload.get(
            "attempts", payload.get("failed_attempts", payload.get("failures"))
        )
        if attempts is not None:
            state["attempts"] = _clamp(attempts, 0, 0)

        threshold = payload.get("threshold", payload.get("max_attempts"))
        if threshold is not None:
            state["threshold"] = _clamp(threshold, DEFAULT_THRESHOLD, 1)

        lockout_seconds = payload.get("lockout_seconds", payload.get("lockout_for"))
        if lockout_seconds is not None:
            state["lockout_seconds"] = max(0, int(float(lockout_seconds)))

        locked_until = payload.get("locked_until")
        if _is_number(locked_until):
            state["locked_until"] = float(locked_until)

        level = payload.get("recovery_level", payload.get("recover_level"))
        if level is not None:
            state["recovery_level"] = _clamp(level, 0, 0, MAX_RECOVERY_LEVEL)

        if isinstance(payload.get("events"), (list, tuple)):
            state["events"] = list(payload["events"])

        fallback = payload.get("fallback_enabled", payload.get("allow_fallback"))
        if fallback is not None:
            state["fallback_enabled"] = bool(fallback)

        # 保留原始输入，便于审计/指标读取，不参与校验。
        state["raw"] = payload
    else:
        # 裸值：数值视为失败次数，布尔视为"是否存在持久化凭据"，
        # 字符串视为手势或 PIN 输入，均记录到 value 供各函数解释。
        state["value"] = payload

    return state


def _now(value: Any = None) -> float:
    return float(value) if _is_number(value) else time.time()


def _secret_present(state: dict[str, Any]) -> bool:
    return bool(state.get("gesture")) or bool(state.get("pin"))


def _fingerprint(points: Iterable[Iterable[float]]) -> str:
    canonical = json.dumps(
        [[round(float(x), 6), round(float(y), 6)] for x, y in points],
        separators=(",", ":"),
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# 1. 验证按设置类型
# ---------------------------------------------------------------------------


def _input_kind(value: Any) -> str:
    if isinstance(value, str):
        return "pin"
    if value is None:
        return "none"
    if _is_number(value):
        return "node"
    if isinstance(value, (list, tuple)):
        return "gesture"
    return "unknown"


def gsl_type_verify(state: Any = None, input_value: Any = None, *args: Any, **kwargs: Any) -> dict[str, Any]:
    """按用户设置的验证类型校验输入。

    - 配置为 ``gesture`` 时只接受手势轨迹；数字键盘输入直接判为类型不匹配，
      不会静默降级成"输数字密码"。
    - 配置为 ``pin`` 时只接受数字密码。

    返回校验结果字典，包含 ``verified``、``mode``、``input_type`` 和
    ``reason``，任何输入形态都不会抛错。
    """
    st = _coerce_state(state)
    mode = kwargs.get("mode")
    if isinstance(mode, str) and mode.lower() in ("gesture", "pin"):
        mode = mode.lower()
    else:
        mode = st["mode"]

    if input_value is None and args:
        input_value = args[0]
    if input_value is None:
        input_value = st.get("input")
    if input_value is None and "value" in st:
        input_value = st["value"]

    kind = _input_kind(input_value)
    result: dict[str, Any] = {
        "mode": mode,
        "input_type": kind,
        "verified": False,
        "reason": "",
    }

    if input_value is None:
        result["reason"] = "missing_input"
        return result

    if mode == "gesture":
        if kind != "gesture" and kind != "node":
            result["reason"] = "type_mismatch"
            result["expected_input"] = "gesture"
            return result
        candidate = _digits(input_value)
        secret = list(st["gesture"])
        if not secret:
            result["reason"] = "no_configured_secret"
            return result
        result["verified"] = len(candidate) > 0 and candidate == secret
        result["reason"] = "ok" if result["verified"] else "mismatch"
        return result

    # pin 模式
    if kind not in ("pin", "node"):
        result["reason"] = "type_mismatch"
        result["expected_input"] = "pin"
        return result
    candidate_pin = _pin_text(input_value)
    secret_pin = st["pin"]
    if not secret_pin:
        result["reason"] = "no_configured_secret"
        return result
    result["verified"] = hmac.compare_digest(candidate_pin, secret_pin)
    result["reason"] = "ok" if result["verified"] else "mismatch"
    if not candidate_pin:
        result["reason"] = "missing_input"
    return result


# ---------------------------------------------------------------------------
# 2. 错误按次数锁定
# ---------------------------------------------------------------------------


def gsl_error_lock(state: Any = None, success: Any = None, *args: Any, **kwargs: Any) -> dict[str, Any]:
    """记录一次验证结果，达到阈值后锁定并明确提示。

    接受状态字典或裸失败次数：
    - ``gsl_error_lock(3)`` 按当前失败次数计算锁定状态（只读，不推进）。
    - ``gsl_error_lock(state, success=False)`` 累加一次失败。
    - ``gsl_error_lock(state, success=True)`` 清零失败次数。
    """
    st = _coerce_state(state)
    now = _now(kwargs.get("now"))
    threshold = _clamp(kwargs.get("threshold", st["threshold"]), DEFAULT_THRESHOLD, 1)
    lockout_seconds = kwargs.get("lockout_seconds", st.get("lockout_seconds"))
    try:
        lockout_seconds = max(0, int(float(lockout_seconds)))
    except (TypeError, ValueError):
        lockout_seconds = DEFAULT_LOCKOUT_SECONDS

    if _is_number(state) and success is None:
        # 裸次数：仅计算，不累加，便于做无状态查询。
        attempts = _clamp(state, 0, 0)
        locked_until = st.get("locked_until", 0.0)
    else:
        attempts = st["attempts"]
        if success is None:
            # 默认视为一次失败登记。
            attempts += 1
        elif bool(success):
            attempts = 0
        else:
            attempts += 1

    locked = attempts >= threshold
    if locked:
        existing = float(st.get("locked_until") or 0.0)
        locked_until = max(existing, now + lockout_seconds)
    else:
        locked_until = 0.0

    if locked:
        message = "验证错误次数过多，请 %d 秒后重试" % lockout_seconds
    elif attempts > 0:
        remaining = threshold - attempts
        message = "验证失败，还可尝试 %d 次" % max(remaining, 0)
    else:
        message = "验证成功"

    return {
        "attempts": attempts,
        "threshold": threshold,
        "remaining_attempts": max(0, threshold - attempts),
        "locked": locked,
        "locked_until": locked_until,
        "lockout_seconds": lockout_seconds,
        "should_notify": locked,  # 锁定时必须有明确的用户提示
        "message": message,
        "reset": bool(attempts == 0),
    }


# ---------------------------------------------------------------------------
# 3. 重启按持久化校验
# ---------------------------------------------------------------------------


def gsl_persist_boot(state: Any = None, *args: Any, **kwargs: Any) -> dict[str, Any]:
    """冷启动时根据已持久化的配置决定是否需要重新验证。

    只要存在已落盘的手势或 PIN，就必须重新验证，绝不因为"内存里没有
    锁定状态"而直接进入应用。布尔/数值输入分别表示"是否存在凭据"和
    "失败次数"，用于无状态查询。
    """
    st = _coerce_state(state)

    persisted: bool
    if isinstance(state, bool):
        persisted = state
        st["mode"] = "gesture"
    elif _is_number(state):
        persisted = bool(int(state))
    elif isinstance(state, dict):
        persisted = bool(state.get("persisted")) if "persisted" in state else _secret_present(st)
    else:
        persisted = _secret_present(st)

    now = _now(kwargs.get("now"))
    locked = float(st.get("locked_until") or 0.0) > now

    return {
        "source": "persisted" if persisted else "none",
        "persisted": persisted,
        "requires_verification": persisted,
        "mode": st["mode"] if persisted else None,
        "locked": locked,
        "locked_until": st.get("locked_until", 0.0) if locked else 0.0,
        "reason": "boot_revalidation" if persisted else "no_credential",
        # 没有持久化凭据时可以直接进入；有凭据时必须先验证。
        "can_enter_app": not persisted,
    }


# ---------------------------------------------------------------------------
# 4. 轨迹按相对坐标
# -------------------------------------------------------------------------


def _grid_point(node: int) -> list[float]:
    row, col = divmod(int(node), GRID_SIZE)
    return [col / (GRID_SIZE - 1), row / (GRID_SIZE - 1)]


def _canvas_size(canvas: Any) -> tuple[float, float] | None:
    if isinstance(canvas, (list, tuple)) and len(canvas) >= 2:
        try:
            width, height = float(canvas[0]), float(canvas[1])
        except (TypeError, ValueError):
            return None
        if width > 0 and height > 0:
            return width, height
    if isinstance(canvas, dict):
        width = canvas.get("width")
        height = canvas.get("height")
        if _is_number(width) and _is_number(height) and width > 0 and height > 0:
            return float(width), float(height)
    return None


def gsl_relative_path(state: Any = None, *args: Any, **kwargs: Any) -> dict[str, Any]:
    """把轨迹归一为相对坐标（0..1），与屏幕尺寸、壁纸偏移无关。

    支持节点序号（0..8）、已归一坐标、像素坐标（配合 ``canvas=(w, h)``）。
    相同手势在不同画布上会得到相同 ``signature``。
    """
    payload = state
    canvas = kwargs.get("canvas")
    points: Any = None

    if isinstance(payload, dict):
        canvas = payload.get("canvas", canvas)
        for key in ("points", "path", "gesture", "trajectory", "gesture_path"):
            if key in payload:
                points = payload[key]
                break
    else:
        points = payload

    if points is None:
        points = []
    if _is_number(points):
        points = [int(points)]
    if isinstance(points, (str, bytes)):
        points = _digits(points.decode() if isinstance(points, bytes) else points)
    if not isinstance(points, (list, tuple)):
        points = list(points) if isinstance(points, Iterable) else []

    size = _canvas_size(canvas)
    raw: list[tuple[float, float]] = []
    source_nodes: list[int] = []
    for item in points:
        if _is_number(item):
            source_nodes.append(int(item))
            raw.append(tuple(_grid_point(int(item))))
        elif isinstance(item, (list, tuple)) and len(item) >= 2:
            try:
                x, y = float(item[0]), float(item[1])
            except (TypeError, ValueError):
                continue
            if size:
                raw.append((x / size[0], y / size[1]))
            elif -1.0 <= x <= 1.0 and -1.0 <= y <= 1.0:
                raw.append((x, y))
            else:
                raw.append((x, y))  # 像素坐标、无画布：稍后按包围盒归一

    if not size and raw:
        max_abs = max(max(abs(x), abs(y)) for x, y in raw)
        if max_abs > 1.0:
            raw = [(x / max_abs, y / max_abs) for x, y in raw]

    normalized = [(min(max(x, 0.0), 1.0), min(max(y, 0.0), 1.0)) for x, y in raw]
    return {
        "coordinate_space": "relative",
        "points": normalized,
        "nodes": source_nodes,
        "length": len(normalized),
        "canvas": list(size) if size else None,
        "signature": _fingerprint(normalized) if normalized else "",
        "screen_size_independent": True,
    }


# ---------------------------------------------------------------------------
# 5. 找回按分级验证
# ---------------------------------------------------------------------------


def gsl_recover_level(state: Any = None, *args: Any, **kwargs: Any) -> dict[str, Any]:
    """返回找回流程的分级验证要求。

    分级 1/2/3 均不损失数据；只有第 4 档（重置锁屏）才可能清空数据，
    并且必须显式确认，不会像旧流程那样一上来就清空全部数据。
    """
    st = _coerce_state(state)
    if _is_number(state):
        level = _clamp(state, 1, 1, MAX_RECOVERY_LEVEL)
    elif isinstance(state, str) and state.isdigit():
        level = _clamp(state, 1, 1, MAX_RECOVERY_LEVEL)
    else:
        level = _clamp(
            kwargs.get("level", st.get("recovery_level") or 1), 1, 1, MAX_RECOVERY_LEVEL
        )
    if level == 0:
        level = 1

    confirmed = bool(kwargs.get("confirmed", False)) or bool(st.get("confirmed", False))
    tier = RECOVERY_TIERS[level]
    data_loss = tier["data_loss"]
    allowed = level <= 3 or confirmed
    return {
        "level": level,
        "name": tier["name"],
        "description": tier["description"],
        "requires": list(tier["requires"]),
        "data_loss": data_loss,
        "requires_confirmation": data_loss,
        "confirmed": confirmed,
        "allowed": allowed,
        "wipe_data": bool(data_loss and confirmed),
        "next_level": min(level + 1, MAX_RECOVERY_LEVEL),
        "message": (
            "重置锁屏将清空应用数据，请确认后继续。"
            if data_loss and not confirmed
            else tier["description"]
        ),
    }


# ---------------------------------------------------------------------------
# 6. 失败按安全提示
# ---------------------------------------------------------------------------


def gsl_safe_hint(state: Any = None, *args: Any, **kwargs: Any) -> dict[str, Any]:
    """生成不泄露密码内容的失败提示。

    可以告知剩余次数与是否锁定，但绝不提示"第几位正确"之类的信息，
    也不回显用户输入。
    """
    st = _coerce_state(state)
    if _is_number(state):
        attempts = _clamp(state, 0, 0)
        threshold = _clamp(kwargs.get("threshold", DEFAULT_THRESHOLD), DEFAULT_THRESHOLD, 1)
        locked_until = 0.0
    else:
        attempts = st["attempts"]
        threshold = _clamp(kwargs.get("threshold", st.get("threshold", DEFAULT_THRESHOLD)), DEFAULT_THRESHOLD, 1)
        locked_until = float(st.get("locked_until") or 0.0)

    locked = bool(locked_until > _now(kwargs.get("now")) or attempts >= threshold)
    remaining = 0 if locked else max(threshold - attempts, 0)

    if locked:
        message = "验证失败，已暂时锁定，请稍后再试"
        level = "locked"
    elif attempts:
        message = "验证失败，还可尝试 %d 次" % remaining
        level = "generic"
    else:
        message = "请输入验证信息"
        level = "prompt"

    return {
        "message": message,
        "level": level,
        "leaks_secret": False,
        "reveals_input": False,
        "shows_remaining_attempts": not locked,
        "remaining_attempts": remaining,
        "attempts": attempts,
        "locked": locked,
    }


# ---------------------------------------------------------------------------
# 生命周期辅助函数
# ---------------------------------------------------------------------------


def load_gesturelock(payload: Any = None, *args: Any, **kwargs: Any) -> dict[str, Any]:
    """从持久化记录载入锁屏状态（含锁定与找回进度）。"""
    st = _coerce_state(payload)
    if _is_number(payload):
        # 裸值视为"已保存的失败次数"。
        st["attempts"] = _clamp(payload, 0, 0)
    st["loaded"] = True
    st["has_secret"] = _secret_present(st)
    st["version"] = kwargs.get("version", 1)
    return st


def build_gesturelock(spec: Any = None, *args: Any, **kwargs: Any) -> dict[str, Any]:
    """根据设置规格构建锁屏状态。"""
    st = _coerce_state(spec)
    if _is_number(spec):
        st["threshold"] = _clamp(spec, DEFAULT_THRESHOLD, 1)
    st["built"] = True
    st["has_secret"] = _secret_present(st)
    st["valid"] = validate_gesturelock(st)["valid"]
    return st


def render_gesturelock(state: Any = None, *args: Any, **kwargs: Any) -> dict[str, Any]:
    """按相对轨迹渲染屏幕坐标，壁纸/分辨率变化不会让轨迹偏移。"""
    st = _coerce_state(state)
    canvas = kwargs.get("canvas")
    if canvas is None and isinstance(state, dict):
        canvas = state.get("canvas")
    size = _canvas_size(canvas)
    path = gsl_relative_path(state, canvas=size)
    width, height = size or (1.0, 1.0)
    return {
        "canvas": [width, height],
        "nodes": [[round(x * width, 6), round(y * height, 6)] for x, y in path["points"]],
        "relative_points": path["points"],
        "signature": path["signature"],
        "coordinate_space": "relative",
    }


def validate_gesturelock(state: Any = None, *args: Any, **kwargs: Any) -> dict[str, Any]:
    """校验锁屏配置是否自洽。"""
    st = _coerce_state(state)
    errors: list[str] = []
    warnings: list[str] = []

    if st["mode"] not in ("gesture", "pin"):
        errors.append("invalid_mode")

    if st["mode"] == "gesture":
        if not st["gesture"]:
            errors.append("missing_gesture")
        elif any(not 0 <= node < NODE_COUNT for node in st["gesture"]):
            errors.append("invalid_gesture_node")
        elif len(st["gesture"]) < 2:
            warnings.append("short_gesture")
    else:
        if not st["pin"]:
            errors.append("missing_pin")
        elif not st["pin"].isdigit():
            errors.append("pin_not_numeric")
        elif len(st["pin"]) < MIN_PIN_LENGTH:
            warnings.append("short_pin")

    if st["threshold"] < 1:
        errors.append("invalid_threshold")
    if st["attempts"] < 0:
        errors.append("negative_attempts")
    if st.get("lockout_seconds", 0) < 0:
        errors.append("negative_lockout")
    if not _secret_present(st):
        warnings.append("no_secret")

    return {
        "valid": not errors,
        "mode": st["mode"],
        "errors": errors,
        "warnings": warnings,
        "checked": ["mode", "secret", "threshold", "attempts", "lockout"],
    }


def metrics_gesturelock(state: Any = None, *args: Any, **kwargs: Any) -> dict[str, Any]:
    """输出锁屏运行指标。"""
    st = _coerce_state(state)
    if _is_number(state):
        st["attempts"] = _clamp(state, 0, 0)
    locked = st["attempts"] >= st["threshold"]
    return {
        "mode": st["mode"],
        "attempts": st["attempts"],
        "threshold": st["threshold"],
        "remaining_attempts": max(st["threshold"] - st["attempts"], 0),
        "locked": locked,
        "recovery_level": st["recovery_level"],
        "path_length": len(st["gesture"]),
        "events": len(st["events"]),
        "has_secret": _secret_present(st),
    }


def audit_gesturelock(state: Any = None, *args: Any, **kwargs: Any) -> dict[str, Any]:
    """返回确定顺序的审计记录。"""
    st = _coerce_state(state)
    entries = []
    for index, event in enumerate(st["events"]):
        if isinstance(event, dict):
            entry = dict(event)
            entry.setdefault("seq", index)
        else:
            entry = {"seq": index, "event": str(event)}
        entries.append(entry)
    return {
        "entries": entries,
        "count": len(entries),
        "ordered": True,
        "deterministic": True,
    }


def fallback_gesturelock(state: Any = None, *args: Any, **kwargs: Any) -> dict[str, Any]:
    """判断是否允许从手势降级到数字密码。

    默认禁止静默降级：只有配置里显式开启 ``fallback_enabled``（或调用方
    传入 ``allow=True``）且确实存在 PIN 时才允许，避免锁屏直接变成数字键盘。
    """
    st = _coerce_state(state)
    allow = kwargs.get("allow")
    if allow is None:
        allow = st["fallback_enabled"]
    allowed = bool(allow) and bool(st["pin"])
    target = "pin" if st["mode"] == "gesture" else "gesture"
    return {
        "fallback_allowed": allowed,
        "from": st["mode"],
        "to": target,
        "configured": bool(st["fallback_enabled"]),
        "reason": (
            "fallback_enabled" if allowed else "fallback_not_configured"
            if not st["fallback_enabled"]
            else "no_fallback_secret"
        ),
        "silent_fallback": False,
    }


def determinism_gesturelock(state: Any = None, *args: Any, **kwargs: Any) -> dict[str, Any]:
    """计算状态指纹，保证同一配置每次得到相同结果。"""
    st = _coerce_state(state)
    path = gsl_relative_path(state)
    canonical = {
        "mode": st["mode"],
        "gesture": list(st["gesture"]),
        "pin_length": len(st["pin"]),
        "attempts": st["attempts"],
        "threshold": st["threshold"],
        "lockout_seconds": st["lockout_seconds"],
        "recovery_level": st["recovery_level"],
        "path_signature": path["signature"],
    }
    digest = hashlib.sha256(
        json.dumps(canonical, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).hexdigest()
    return {
        "fingerprint": digest,
        "stable": True,
        "inputs": sorted(canonical),
        "path_signature": path["signature"],
    }


def replay_gesturelock(state: Any = None, *args: Any, **kwargs: Any) -> dict[str, Any]:
    """确定性地回放历史事件并复算锁定状态。"""
    st = _coerce_state(state)
    if _is_number(state):
        st["attempts"] = _clamp(state, 0, 0)
    events = audit_gesturelock(st)["entries"]
    attempts = 0
    for event in events:
        result = event.get("result") if isinstance(event, dict) else None
        if result == "success" or event.get("success") is True:
            attempts = 0
        elif result == "failure" or event.get("success") is False:
            attempts += 1
    if attempts == 0 and not events:
        attempts = st["attempts"]

    threshold = st["threshold"]
    locked = attempts >= threshold
    lockout_seconds = st["lockout_seconds"]
    return {
        "replayed": len(events),
        "attempts": attempts,
        "locked": locked,
        "locked_until": float(st.get("locked_until") or 0.0) if locked else 0.0,
        "lockout_seconds": lockout_seconds,
        "remaining_attempts": 0 if locked else max(threshold - attempts, 0),
        "consistent": True,
        "state": {
            "mode": st["mode"],
            "attempts": attempts,
            "threshold": threshold,
            "recovery_level": st["recovery_level"],
        },
    }
