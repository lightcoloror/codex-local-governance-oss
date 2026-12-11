"""Declarative infographic route recommender and fail-closed visual-semantic coupling validator."""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from importlib import resources
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry

import contract_integrity as integrity

ASPECT_RATIO_MAP: dict[str, float] = {
    "3:4": 3.0 / 4.0,
    "4:3": 4.0 / 3.0,
    "1:1": 1.0,
    "16:9": 16.0 / 9.0,
}

DEFAULT_ICON_DENYLIST = frozenset({"sparkles", "wand-2", "lightbulb", "rocket", "brain-circuit", "stars"})
HOLLOW_DELETION_RE = re.compile(r"(?i)\b(?:looks nice|just decorative|aesthetic only|fills space|placeholder)\b")
HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")


@dataclass
class Diagnostic:
    rule_id: str
    severity: str
    page_id: str | None
    element_id: str | None
    message: str


def default_spec_schema_path() -> Path:
    return Path(
        str(
            resources.files("governance_assets").joinpath(
                "orchestration/v1/schemas/visual-coupling-spec.schema.v1.json"
            )
        )
    )


def _norm_token(value: str) -> str:
    return re.sub(r"[\s\-]+", "_", value.strip().lower())


def _relative_luminance(hex_color: str) -> float:
    if not HEX_COLOR_RE.match(hex_color.strip()):
        raise ValueError(f"Invalid hex color: {hex_color}")
    raw = hex_color.strip()[1:]
    channels = [int(raw[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    l1 = _relative_luminance(fg_hex)
    l2 = _relative_luminance(bg_hex)
    return (max(l1, l2) + 0.05) / (min(l1, l2) + 0.05)


def recommend_route(
    *,
    routes_path: Path,
    page_role: str | None = None,
    platform: str = "portrait_feed",
    profile: str = "primary",
    list_roles: bool = False,
) -> tuple[int, dict[str, Any]]:
    data = integrity.load_json(routes_path, error_code="ROUTES_INVALID")
    if data.get("schema_version") != "visual-route-table.v1":
        return 2, {"status": "block", "error": "Unsupported route-table schema_version."}

    if list_roles:
        return 0, {
            "status": "pass",
            "platforms": data.get("platforms") or [],
            "profiles": sorted((data.get("style_profiles") or {}).keys()),
            "page_roles": [
                {
                    "id": r.get("id"),
                    "aliases": r.get("aliases") or [],
                    "primary_route": r.get("primary_route"),
                    "fallback_route": r.get("fallback_route"),
                }
                for r in (data.get("page_roles") or [])
            ],
        }

    if not page_role:
        return 2, {"status": "block", "error": "Provide --page-role or --list-roles."}

    platforms = data.get("platforms") or []
    if platform not in platforms:
        return 2, {"status": "block", "error": f"Unsupported platform '{platform}'.", "valid_platforms": platforms}

    profiles = data.get("style_profiles") or {}
    if profile not in profiles:
        return 2, {"status": "block", "error": f"Unsupported profile '{profile}'.", "valid_profiles": sorted(profiles)}

    roles = data.get("page_roles") or []
    query = _norm_token(page_role)
    matched_role = None
    for role in roles:
        if _norm_token(str(role.get("id") or "")) == query:
            matched_role = role
            break
    if matched_role is None:
        for role in roles:
            if query in [_norm_token(str(a)) for a in (role.get("aliases") or [])]:
                matched_role = role
                break
    if matched_role is None:
        return 2, {
            "status": "block",
            "error": f"Unknown page_role '{page_role}'.",
            "valid_page_roles": [r.get("id") for r in roles],
        }

    routes_by_id = {str(rt["id"]): rt for rt in (data.get("routes") or []) if isinstance(rt, dict) and rt.get("id")}
    primary_id = str(matched_role.get("primary_route") or "")
    primary_obj = routes_by_id.get(primary_id)
    if primary_obj is None:
        return 2, {"status": "block", "error": f"Primary route '{primary_id}' missing from routes table."}

    fallback_id = matched_role.get("fallback_route")
    prof_obj = profiles[profile]
    pref_styles = (matched_role.get("preferred_styles_by_profile") or {}).get(profile)
    rec_styles = list(pref_styles) if pref_styles else list(prof_obj.get("primary_styles") or [])

    return 0, {
        "status": "pass",
        "platform": platform,
        "profile": profile,
        "matched_role": matched_role["id"],
        "primary_route": primary_id,
        "fallback_route": fallback_id,
        "recommended_styles": rec_styles,
        "avoid_styles": list(prof_obj.get("avoid_styles") or []),
        "hard_constraints": dict(primary_obj.get("hard_constraints") or {}),
        "required_checks": list(matched_role.get("required_checks") or []),
        "rationale": matched_role.get("rationale", ""),
    }


def _check_palette(diags: list[Diagnostic], palette: dict[str, Any] | None, page_id: str | None) -> None:
    if not isinstance(palette, dict):
        return
    bg = palette.get("background_hex")
    fg = palette.get("text_hex")
    if not bg or not fg:
        return
    pairs = [("text_hex", fg, "background_hex", bg)]
    if palette.get("surface_hex"):
        pairs.append(("text_hex", fg, "surface_hex", palette["surface_hex"]))
    if palette.get("muted_text_hex"):
        pairs.append(("muted_text_hex", palette["muted_text_hex"], "background_hex", bg))
    for fn, fv, bn, bv in pairs:
        try:
            ratio = contrast_ratio(str(fv), str(bv))
        except ValueError as exc:
            diags.append(Diagnostic("GVL-CONTRAST-001", "block", page_id, None, str(exc)))
            continue
        if ratio < 4.5:
            diags.append(
                Diagnostic(
                    "GVL-CONTRAST-001",
                    "block",
                    page_id,
                    None,
                    f"Contrast {ratio:.2f}:1 (< 4.5:1) between {fn}={fv} and {bn}={bv}.",
                )
            )


def validate_spec(
    *,
    spec_path: Path,
    schema_path: Path | None = None,
    routes_path: Path | None = None,
    icon_policy_path: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    resolved_schema = (schema_path or default_spec_schema_path()).resolve()
    schema = integrity.load_json(resolved_schema)
    Draft202012Validator.check_schema(schema)
    spec = integrity.load_json(spec_path, error_code="SPEC_INVALID")

    diags: list[Diagnostic] = []
    errors = list(
        Draft202012Validator(schema, registry=Registry(), format_checker=FormatChecker()).iter_errors(spec)
    )
    for err in errors:
        loc = "/".join(str(p) for p in err.absolute_path) or "$"
        diags.append(Diagnostic("GVL-SCHEMA-001", "block", None, loc, f"{resolved_schema.name}:{loc}:{err.message}"))

    valid_routes: set[str] | None = None
    if routes_path is not None:
        routes_doc = integrity.load_json(routes_path, error_code="ROUTES_INVALID")
        valid_routes = {str(r["id"]) for r in (routes_doc.get("routes") or []) if isinstance(r, dict) and r.get("id")}

    deny_icons = set(DEFAULT_ICON_DENYLIST)
    allow_icons: set[str] | None = None
    if icon_policy_path is not None:
        ip = integrity.load_json(icon_policy_path, error_code="ICON_POLICY_INVALID")
        deny_icons.update(str(x).strip().lower() for x in (ip.get("icon_denylist") or []) if str(x).strip())
        if isinstance(ip.get("icon_allowlist"), list):
            allow_icons = {str(x).strip().lower() for x in ip["icon_allowlist"] if str(x).strip()}

    canvas = spec.get("canvas") or {}
    cw = int(canvas.get("width") or 0)
    ch = int(canvas.get("height") or 0)
    ratio_key = str(spec.get("aspect_ratio") or "")
    expected_ratio = ASPECT_RATIO_MAP.get(ratio_key)
    if cw > 0 and ch > 0 and expected_ratio is not None:
        actual_ratio = cw / ch
        if abs(actual_ratio - expected_ratio) > 0.04:
            diags.append(
                Diagnostic(
                    "GVL-CANVAS-001",
                    "block",
                    None,
                    None,
                    f"Canvas {cw}x{ch} ratio {actual_ratio:.3f} mismatches declared {ratio_key}.",
                )
            )

    _check_palette(diags, spec.get("palette"), None)
    margin = int(canvas.get("safe_margin_px") or 0)
    margin_pct_x = (margin / cw) * 100.0 if cw > 0 else 0.0
    margin_pct_y = (margin / ch) * 100.0 if ch > 0 else 0.0

    for page in spec.get("pages") or []:
        if not isinstance(page, dict):
            continue
        pid = str(page.get("page_id") or "")
        _check_palette(diags, page.get("palette"), pid)
        if valid_routes is not None and page.get("route_id") not in valid_routes:
            diags.append(
                Diagnostic("GVL-ROUTE-001", "block", pid, None, f"Unknown route_id '{page.get('route_id')}'.")
            )

        text_ids = {str(tb.get("id")) for tb in (page.get("text_blocks") or []) if isinstance(tb, dict) and tb.get("id")}
        visuals = [ve for ve in (page.get("visual_elements") or []) if isinstance(ve, dict)]
        visual_ids = {str(ve.get("id")) for ve in visuals if ve.get("id")}

        for claim in page.get("data_claims") or []:
            if not isinstance(claim, dict):
                continue
            cid = str(claim.get("claim_id") or "")
            aid = str(claim.get("anchor_id") or "")
            if aid not in visual_ids:
                diags.append(
                    Diagnostic(
                        "GVL-CLAIM-ANCHOR-001",
                        "block",
                        pid,
                        cid,
                        f"Data claim '{cid}' anchor_id='{aid}' is not bound to any visual_elements[].id.",
                    )
                )

        for ve in visuals:
            eid = str(ve.get("id") or "")
            if ve.get("semantic_role") == "decoration":
                diags.append(
                    Diagnostic("GVL-COHERENCE-001", "block", pid, eid, "Standalone 'decoration' role is forbidden.")
                )
            if ve.get("binds_to_text") not in text_ids:
                diags.append(
                    Diagnostic(
                        "GVL-COHERENCE-002",
                        "block",
                        pid,
                        eid,
                        f"Visual '{eid}' binds_to_text='{ve.get('binds_to_text')}' not found in text_blocks.",
                    )
                )
            del_impact = str(ve.get("deletion_impact") or "").strip()
            if len(del_impact) < 10 or HOLLOW_DELETION_RE.search(del_impact):
                diags.append(
                    Diagnostic("GVL-COHERENCE-003", "block", pid, eid, f"Hollow deletion_impact on '{eid}'.")
                )
            if all(k in ve for k in ("x_pct", "y_pct", "w_pct", "h_pct")):
                x, y, w, h = float(ve["x_pct"]), float(ve["y_pct"]), float(ve["w_pct"]), float(ve["h_pct"])
                if x < margin_pct_x or y < margin_pct_y or (x + w) > (100.0 - margin_pct_x) or (y + h) > (100.0 - margin_pct_y):
                    diags.append(
                        Diagnostic("GVL-SAFEZONE-001", "block", pid, eid, f"Visual box '{eid}' violates safe_margin_px.")
                    )

            if ve.get("kind") == "icon":
                icon_name = str(ve.get("icon_id") or "").strip().lower()
                if not icon_name:
                    diags.append(Diagnostic("GVL-ICON-001", "block", pid, eid, "Icon element requires icon_id."))
                elif icon_name in deny_icons:
                    diags.append(
                        Diagnostic("GVL-ICON-001", "block", pid, eid, f"Forbidden cliche icon '{icon_name}'.")
                    )
                elif allow_icons is not None and icon_name not in allow_icons:
                    diags.append(
                        Diagnostic("GVL-ICON-001", "block", pid, eid, f"Icon '{icon_name}' not in icon_allowlist.")
                    )

            is_evidence = ve.get("semantic_role") == "evidence-crop" or ve.get("source_type") in (
                "real-capture",
                "screen-capture",
                "document-scan",
            )
            if is_evidence:
                if ve.get("rights_verified") is not True or ve.get("privacy_scrubbed") is not True:
                    diags.append(
                        Diagnostic(
                            "GVL-EVIDENCE-001",
                            "block",
                            pid,
                            eid,
                            f"Documentary visual '{eid}' requires rights_verified=true and privacy_scrubbed=true.",
                        )
                    )
                asset_path = str(ve.get("asset_path") or "").strip()
                if asset_path and (asset_path.startswith(("/", "\\")) or ".." in Path(asset_path).parts):
                    diags.append(
                        Diagnostic("GVL-EVIDENCE-001", "block", pid, eid, f"Invalid asset_path '{asset_path}'.")
                    )

        proof = page.get("coherence_proof") or {}
        if proof.get("standalone_decoration_count", 1) != 0 or proof.get("deletion_test_passed") is not True:
            diags.append(
                Diagnostic(
                    "GVL-PROOF-001",
                    "block",
                    pid,
                    None,
                    "coherence_proof must certify standalone_decoration_count=0 and deletion_test_passed=true.",
                )
            )

    status = "block" if diags else "pass"
    return (2 if diags else 0), {
        "status": status,
        "spec_id": spec.get("spec_id"),
        "page_count": len(spec.get("pages") or []),
        "diagnostics": [asdict(d) for d in diags],
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("recommend-route")
    r.add_argument("--routes", required=True, type=Path)
    r.add_argument("--platform", default="portrait_feed")
    r.add_argument("--page-role", default=None)
    r.add_argument("--profile", default="primary")
    r.add_argument("--list-roles", action="store_true")

    v = sub.add_parser("validate-spec")
    v.add_argument("--spec", required=True, type=Path)
    v.add_argument("--schema", type=Path, default=None)
    v.add_argument("--routes", type=Path, default=None)
    v.add_argument("--icon-policy", type=Path, default=None)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "recommend-route":
            rc, res = recommend_route(
                routes_path=args.routes,
                page_role=args.page_role,
                platform=args.platform,
                profile=args.profile,
                list_roles=args.list_roles,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return rc
        if args.cmd == "validate-spec":
            rc, res = validate_spec(
                spec_path=args.spec,
                schema_path=args.schema,
                routes_path=args.routes,
                icon_policy_path=args.icon_policy,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return rc
    except integrity.CapsuleError as exc:
        print(json.dumps({"status": "block", "error": exc.code, "detail": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
