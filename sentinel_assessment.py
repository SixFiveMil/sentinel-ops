#!/usr/bin/env python3
"""
Sentinel analytics rule assessment.

Fetches deployed analytics rules and available rule templates from a
Microsoft Sentinel workspace and writes an assessment JSON report.
"""
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

DEFAULT_API_VERSION = "2023-11-01"
DEFAULT_CONTENT_API_VERSIONS = [
    "2025-07-01",
    "2025-02-01",
    "2023-09-01",
    "2023-11-01-preview",
    "2023-07-01-preview",
    "2023-05-01-preview",
    "2023-02-01-preview",
]
DEFAULT_CONTENT_REPO = {
    "owner": "Azure",
    "repo": "Azure-Sentinel",
}

_GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN")


def set_github_token(token: Optional[str]) -> None:
    if token:
        global _GITHUB_TOKEN
        _GITHUB_TOKEN = token


def _sleep_with_backoff(attempt: int, base_delay: float, max_delay: float) -> None:
    delay = min(max_delay, base_delay * (2 ** attempt))
    time.sleep(delay)


def _rest_get_json(
    url: str,
    token: str,
    *,
    max_retries: int,
    base_delay: float,
    max_delay: float,
    operation: str,
) -> Dict[str, Any]:
    last_error: Optional[Exception] = None
    for attempt in range(max_retries + 1):
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                },
            )
            with urllib.request.urlopen(req, timeout=60) as response:
                payload = response.read().decode("utf-8")
            return json.loads(payload)
        except Exception as e:
            if isinstance(e, urllib.error.HTTPError):
                try:
                    detail = e.read().decode("utf-8")
                    last_error = Exception(f"HTTP {e.code}: {detail}")
                except Exception:
                    last_error = e
                # Only retry for transient HTTP errors.
                if e.code not in {429, 500, 502, 503, 504}:
                    break
            else:
                last_error = e
            if attempt >= max_retries:
                break
            print(f"  retrying {operation} after error: {e}")
            _sleep_with_backoff(attempt, base_delay, max_delay)
    raise last_error


def _fetch_all(
    url: str,
    token: str,
    *,
    max_retries: int,
    base_delay: float,
    max_delay: float,
    operation: str,
) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    next_url = url
    while next_url:
        page = _rest_get_json(
            next_url,
            token,
            max_retries=max_retries,
            base_delay=base_delay,
            max_delay=max_delay,
            operation=operation,
        )
        items.extend(page.get("value", []))
        next_url = page.get("nextLink")
    return items


def _github_get_json(url: str) -> Any:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "sentinel-inventory",
            "Accept": "application/vnd.github+json",
        },
    )
    if _GITHUB_TOKEN:
        req.add_header("Authorization", f"Bearer {_GITHUB_TOKEN}")
    with urllib.request.urlopen(req, timeout=60) as response:
        payload = response.read().decode("utf-8")
    return json.loads(payload)


def _github_get_json_with_retries(
    url: str,
    *,
    operation: str,
    max_retries: int = 3,
    base_delay: float = 1.0,
    max_delay: float = 16.0,
) -> Any:
    last_error: Optional[Exception] = None
    for attempt in range(max_retries + 1):
        try:
            return _github_get_json(url)
        except urllib.error.HTTPError as e:
            detail = ""
            try:
                detail = e.read().decode("utf-8", errors="replace")
            except Exception:
                detail = str(e)
            rate_remaining = e.headers.get("X-RateLimit-Remaining")
            rate_reset = e.headers.get("X-RateLimit-Reset")
            extra = []
            if rate_remaining is not None:
                extra.append(f"rate_remaining={rate_remaining}")
            if rate_reset:
                try:
                    reset_dt = datetime.fromtimestamp(int(rate_reset), tz=timezone.utc)
                    extra.append(f"rate_reset_utc={reset_dt.isoformat()}")
                except Exception:
                    extra.append(f"rate_reset={rate_reset}")
            extra_str = f" ({', '.join(extra)})" if extra else ""
            print(f"GitHub API error {e.code} during {operation}: {detail}{extra_str}")
            last_error = e
            if e.code in {403, 429} and rate_remaining == "0" and rate_reset:
                try:
                    reset_epoch = int(rate_reset)
                    now_epoch = int(time.time())
                    sleep_seconds = max(reset_epoch - now_epoch + 1, 1)
                    print(f"Rate limit hit; sleeping {sleep_seconds}s before retry.")
                    time.sleep(sleep_seconds)
                    continue
                except Exception:
                    pass
            if e.code not in {403, 429, 500, 502, 503, 504}:
                break
        except Exception as e:
            print(f"GitHub API error during {operation}: {e}")
            last_error = e
        if attempt >= max_retries:
            break
        _sleep_with_backoff(attempt, base_delay, max_delay)
    raise last_error


def build_content_repo_mapping_search(
    owner: str,
    repo: str,
    template_ids: List[str],
    *,
    sleep_seconds: float = 0.2,
    max_templates: int = 0,
) -> Dict[str, str]:
    mapping: Dict[str, str] = {}
    ids = [t for t in template_ids if t]
    if max_templates:
        ids = ids[:max_templates]
    total = len(ids)
    start_time = time.time()
    last_log = start_time
    failed_requests = 0
    for idx, template_id in enumerate(ids, start=1):
        if template_id in mapping:
            continue
        query = urllib.parse.quote(f"repo:{owner}/{repo} path:Solutions \"{template_id}\"")
        url = f"https://api.github.com/search/code?q={query}"
        try:
            data = _github_get_json_with_retries(
                url,
                operation=f"search for template {template_id}",
            )
        except Exception:
            failed_requests += 1
            continue
        items = data.get("items", []) if isinstance(data, dict) else []
        solution = None
        for item in items:
            path = item.get("path", "")
            if not path.startswith("Solutions/"):
                continue
            parts = path.split("/")
            if len(parts) >= 3:
                solution = parts[1]
                break
        if solution:
            mapping[template_id] = solution
        now = time.time()
        if now - last_log >= 5:
            elapsed = max(now - start_time, 1.0)
            rate = idx / elapsed
            remaining = max(total - idx, 0)
            eta_seconds = int(remaining / rate) if rate > 0 else 0
            print(f"Search progress: {idx}/{total} templates, eta ~{eta_seconds}s")
            last_log = now
        if sleep_seconds:
            time.sleep(sleep_seconds)
    if failed_requests:
        print(f"Search completed with {failed_requests} failed requests out of {total}.")
    return mapping


def load_content_repo_mapping(
    cache_path: str,
    *,
    owner: str,
    repo: str,
    refresh: bool,
    template_ids: Optional[List[str]] = None,
    max_templates: int = 0,
) -> Dict[str, str]:
    if cache_path and os.path.exists(cache_path) and not refresh:
        with open(cache_path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    mapping = build_content_repo_mapping_search(
        owner,
        repo,
        template_ids or [],
        max_templates=max_templates,
    )
    if cache_path:
        os.makedirs(os.path.dirname(cache_path), exist_ok=True)
        with open(cache_path, "w", encoding="utf-8") as handle:
            json.dump(mapping, handle, indent=2)
        if not mapping:
            print(
                "Content repo mapping is empty. "
                "Try setting GITHUB_TOKEN and supplying template IDs."
            )
    return mapping


def _build_workspace_base_url(subscription_id: str, resource_group: str, workspace_name: str) -> str:
    return (
        "https://management.azure.com/subscriptions/"
        f"{subscription_id}/resourceGroups/{resource_group}"
        "/providers/Microsoft.OperationalInsights/workspaces/"
        f"{workspace_name}/providers/Microsoft.SecurityInsights"
    )


def _parse_resource_id(resource_id: str) -> Dict[str, str]:
    parts = [p for p in resource_id.strip("/").split("/") if p]
    parsed = {}
    for i, part in enumerate(parts):
        key = part.lower()
        if key in {"subscriptions", "resourcegroups", "providers", "workspaces"} and i + 1 < len(parts):
            parsed[key] = parts[i + 1]
    return parsed


def list_alert_rules(
    subscription_id: str,
    resource_group: str,
    workspace_name: str,
    token: str,
    *,
    api_version: str,
    max_retries: int,
    base_delay: float,
    max_delay: float,
) -> List[Dict[str, Any]]:
    base = _build_workspace_base_url(subscription_id, resource_group, workspace_name)
    url = f"{base}/alertRules?api-version={api_version}"
    return _fetch_all(
        url,
        token,
        max_retries=max_retries,
        base_delay=base_delay,
        max_delay=max_delay,
        operation="alert rules",
    )


def list_alert_rule_templates(
    subscription_id: str,
    resource_group: str,
    workspace_name: str,
    token: str,
    *,
    api_version: str,
    max_retries: int,
    base_delay: float,
    max_delay: float,
) -> List[Dict[str, Any]]:
    base = _build_workspace_base_url(subscription_id, resource_group, workspace_name)
    url = f"{base}/alertRuleTemplates?api-version={api_version}"
    return _fetch_all(
        url,
        token,
        max_retries=max_retries,
        base_delay=base_delay,
        max_delay=max_delay,
        operation="alert rule templates",
    )


def list_data_connectors(
    subscription_id: str,
    resource_group: str,
    workspace_name: str,
    token: str,
    *,
    api_version: str,
    max_retries: int,
    base_delay: float,
    max_delay: float,
) -> List[Dict[str, Any]]:
    base = _build_workspace_base_url(subscription_id, resource_group, workspace_name)
    url = f"{base}/dataConnectors?api-version={api_version}"
    return _fetch_all(
        url,
        token,
        max_retries=max_retries,
        base_delay=base_delay,
        max_delay=max_delay,
        operation="data connectors",
    )


def list_content_templates(
    subscription_id: str,
    resource_group: str,
    workspace_name: str,
    token: str,
    *,
    api_version: str,
    max_retries: int,
    base_delay: float,
    max_delay: float,
) -> List[Dict[str, Any]]:
    base = _build_workspace_base_url(subscription_id, resource_group, workspace_name)
    url = f"{base}/contentTemplates?api-version={api_version}"
    return _fetch_all(
        url,
        token,
        max_retries=max_retries,
        base_delay=base_delay,
        max_delay=max_delay,
        operation="content templates",
    )


def list_content_products(
    subscription_id: str,
    resource_group: str,
    workspace_name: str,
    token: str,
    *,
    api_version: str,
    max_retries: int,
    base_delay: float,
    max_delay: float,
) -> List[Dict[str, Any]]:
    base = _build_workspace_base_url(subscription_id, resource_group, workspace_name)
    url = f"{base}/contentProducts?api-version={api_version}"
    return _fetch_all(
        url,
        token,
        max_retries=max_retries,
        base_delay=base_delay,
        max_delay=max_delay,
        operation="content products",
    )


def _fetch_content_hub_metadata(
    subscription_id: str,
    resource_group: str,
    workspace_name: str,
    token: str,
    *,
    versions: List[str],
    max_retries: int,
    base_delay: float,
    max_delay: float,
) -> Dict[str, List[Dict[str, Any]]]:
    last_error: Optional[Exception] = None
    for version in versions:
        try:
            templates = list_content_templates(
                subscription_id,
                resource_group,
                workspace_name,
                token,
                api_version=version,
                max_retries=max_retries,
                base_delay=base_delay,
                max_delay=max_delay,
            )
            products = list_content_products(
                subscription_id,
                resource_group,
                workspace_name,
                token,
                api_version=version,
                max_retries=max_retries,
                base_delay=base_delay,
                max_delay=max_delay,
            )
            return {"templates": templates, "products": products}
        except Exception as e:
            last_error = e
            print(f"Content hub metadata fetch failed for api-version {version}: {e}")
            continue
    raise last_error


def _normalize_tactics(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(v) for v in value if v]
    if isinstance(value, str) and value:
        return [value]
    return []


def _rule_enabled(properties: Dict[str, Any]) -> bool:
    enabled = properties.get("enabled")
    if enabled is None:
        return True
    return bool(enabled)


def _extract_required_connectors(properties: Dict[str, Any]) -> List[str]:
    required = properties.get("requiredDataConnectors", [])
    connectors = []
    for entry in required:
        connector_id = entry.get("connectorId") if isinstance(entry, dict) else None
        if connector_id:
            connectors.append(str(connector_id))
    return connectors


def _extract_installed_template_ids(
    content_templates: List[Dict[str, Any]],
) -> Dict[str, Any]:
    installed_ids: List[str] = []
    status_counts: Dict[str, int] = {}

    for template in content_templates:
        props = template.get("properties", {})
        status = props.get("status") or props.get("contentStatus") or props.get("installationState")
        status_label = str(status).lower() if status is not None else "unknown"
        status_counts[status_label] = status_counts.get(status_label, 0) + 1

        content_kind = str(props.get("contentKind") or props.get("kind") or "").lower()
        if content_kind and content_kind not in {"analyticsrule", "analytics rule", "analyticrule"}:
            continue

        if status_label.startswith("installed"):
            template_id = props.get("contentId") or props.get("templateId") or template.get("name")
            if template_id:
                installed_ids.append(str(template_id))

    return {
        "installed_template_ids": sorted(set(installed_ids)),
        "content_template_status_counts": status_counts,
    }


def _extract_solution_key(properties: Dict[str, Any]) -> str:
    for key in ("contentProductId", "contentId", "source", "solution"):
        value = properties.get(key)
        if value:
            return str(value)
    return "unknown"


def _build_content_maps(
    content_templates: List[Dict[str, Any]],
    content_products: List[Dict[str, Any]],
    repo_mapping: Optional[Dict[str, str]] = None,
) -> Dict[str, Dict[str, str]]:
    content_id_to_product: Dict[str, str] = {}
    product_id_to_name: Dict[str, str] = {}

    for product in content_products:
        props = product.get("properties", {})
        product_id = product.get("name") or props.get("contentProductId")
        if not product_id:
            continue
        display_name = props.get("displayName") or props.get("contentProductDisplayName") or product_id
        product_id_to_name[str(product_id)] = str(display_name)

    for template in content_templates:
        props = template.get("properties", {})
        content_id = props.get("contentId") or template.get("name")
        product_id = props.get("contentProductId") or props.get("packageId")
        if content_id and product_id:
            content_id_to_product[str(content_id)] = str(product_id)

    return {
        "content_id_to_product": content_id_to_product,
        "product_id_to_name": product_id_to_name,
        "template_id_to_solution": repo_mapping or {},
    }


def assess_rules_and_templates(
    rules: List[Dict[str, Any]],
    templates: List[Dict[str, Any]],
    data_connectors: List[Dict[str, Any]],
    content_maps: Dict[str, Dict[str, str]],
) -> Dict[str, Any]:
    rules_out = []
    template_to_rules: Dict[str, List[str]] = {}
    tactics_summary: Dict[str, int] = {}
    installed_connectors = set()

    for connector in data_connectors:
        props = connector.get("properties", {})
        connector_id = props.get("connectorId") or connector.get("name") or connector.get("kind")
        if connector_id:
            installed_connectors.add(str(connector_id))

    for rule in rules:
        props = rule.get("properties", {})
        template_name = props.get("alertRuleTemplateName")
        enabled = _rule_enabled(props)
        tactics = _normalize_tactics(props.get("tactics"))
        for tactic in tactics:
            tactics_summary[tactic] = tactics_summary.get(tactic, 0) + (1 if enabled else 0)
        if template_name:
            template_to_rules.setdefault(template_name, []).append(rule.get("name", ""))
        rules_out.append(
            {
                "name": rule.get("name"),
                "display_name": props.get("displayName"),
                "severity": props.get("severity"),
                "tactics": tactics,
                "kind": rule.get("kind"),
                "enabled": enabled,
                "template_name": template_name,
            }
        )

    templates_out = []
    missing_templates = []
    missing_templates_filtered = []
    missing_by_solution: Dict[str, List[Dict[str, Any]]] = {}
    missing_by_tactic: Dict[str, List[Dict[str, Any]]] = {}
    content_id_to_product = content_maps.get("content_id_to_product", {})
    product_id_to_name = content_maps.get("product_id_to_name", {})
    template_id_to_solution = content_maps.get("template_id_to_solution", {})

    for template in templates:
        props = template.get("properties", {})
        template_name = template.get("name")
        matched_rules = template_to_rules.get(template_name, [])
        required_connectors = _extract_required_connectors(props)
        solution_key = _extract_solution_key(props)
        if solution_key in {"unknown", template_name}:
            product_id = content_id_to_product.get(str(template_name))
            if product_id:
                solution_key = product_id_to_name.get(product_id, product_id)
        if solution_key in {"unknown", template_name}:
            repo_solution = template_id_to_solution.get(str(template_name))
            if repo_solution:
                solution_key = repo_solution
        entry = {
            "name": template_name,
            "display_name": props.get("displayName"),
            "severity": props.get("severity"),
            "tactics": _normalize_tactics(props.get("tactics")),
            "kind": template.get("kind"),
            "status": props.get("status"),
            "enabled": bool(matched_rules),
            "matched_rules": matched_rules,
            "solution": solution_key,
            "required_connectors": required_connectors,
        }
        templates_out.append(entry)
        if not entry["enabled"]:
            missing_templates.append(entry)
            if required_connectors:
                if all(connector in installed_connectors for connector in required_connectors):
                    missing_templates_filtered.append(entry)
            else:
                missing_templates_filtered.append(entry)

    for entry in missing_templates_filtered:
        solution_key = entry.get("solution") or "unknown"
        missing_by_solution.setdefault(solution_key, []).append(entry)
        for tactic in entry.get("tactics", []):
            missing_by_tactic.setdefault(tactic, []).append(entry)

    summary = {
        "rules_total": len(rules_out),
        "rules_enabled": sum(1 for r in rules_out if r.get("enabled")),
        "templates_total": len(templates_out),
        "templates_not_enabled": len(missing_templates),
        "templates_not_enabled_filtered": len(missing_templates_filtered),
        "installed_connectors": len(installed_connectors),
        "tactics_covered": tactics_summary,
    }

    return {
        "summary": summary,
        "rules": rules_out,
        "templates": templates_out,
        "missing_templates": missing_templates,
        "missing_templates_filtered": missing_templates_filtered,
        "missing_templates_by_solution": {
            key: {"count": len(items), "templates": items} for key, items in missing_by_solution.items()
        },
        "missing_templates_by_tactic": {
            key: {"count": len(items), "templates": items} for key, items in missing_by_tactic.items()
        },
    }


def assess_workspace(
    credential,
    subscription_id: str,
    resource_group: str,
    workspace_name: str,
    output_dir: str,
    *,
    api_version: str = DEFAULT_API_VERSION,
    content_api_version: Optional[str] = None,
    content_repo_owner: str = DEFAULT_CONTENT_REPO["owner"],
    content_repo_name: str = DEFAULT_CONTENT_REPO["repo"],
    content_repo_cache: Optional[str] = None,
    content_repo_refresh: bool = False,
    content_repo_max_templates: int = 0,
    max_retries: int = 4,
    base_delay: float = 1.0,
    max_delay: float = 16.0,
) -> str:
    token = credential.get_token("https://management.azure.com/.default").token
    rules = list_alert_rules(
        subscription_id,
        resource_group,
        workspace_name,
        token,
        api_version=api_version,
        max_retries=max_retries,
        base_delay=base_delay,
        max_delay=max_delay,
    )
    templates = list_alert_rule_templates(
        subscription_id,
        resource_group,
        workspace_name,
        token,
        api_version=api_version,
        max_retries=max_retries,
        base_delay=base_delay,
        max_delay=max_delay,
    )
    data_connectors = list_data_connectors(
        subscription_id,
        resource_group,
        workspace_name,
        token,
        api_version=api_version,
        max_retries=max_retries,
        base_delay=base_delay,
        max_delay=max_delay,
    )
    content_templates = []
    content_products = []
    repo_mapping: Dict[str, str] = {}
    try:
        versions = list(DEFAULT_CONTENT_API_VERSIONS)
        if content_api_version:
            versions = [content_api_version] + [v for v in versions if v != content_api_version]
        metadata = _fetch_content_hub_metadata(
            subscription_id,
            resource_group,
            workspace_name,
            token,
            versions=versions,
            max_retries=max_retries,
            base_delay=base_delay,
            max_delay=max_delay,
        )
        content_templates = metadata.get("templates", [])
        content_products = metadata.get("products", [])
    except Exception as e:
        print(f"Content hub metadata fetch failed: {e}")

    if not content_repo_cache:
        content_repo_cache = os.path.join(output_dir, "content_repo_mapping.json")
    if not content_products:
        try:
            template_ids = [t.get("name") for t in templates if t.get("name")]
            repo_mapping = load_content_repo_mapping(
                content_repo_cache,
                owner=content_repo_owner,
                repo=content_repo_name,
                refresh=content_repo_refresh,
                template_ids=template_ids,
                max_templates=content_repo_max_templates,
            )
            if not repo_mapping and not content_repo_refresh:
                print("Content repo mapping was empty; retrying with refresh.")
                repo_mapping = load_content_repo_mapping(
                    content_repo_cache,
                    owner=content_repo_owner,
                    repo=content_repo_name,
                    refresh=True,
                    template_ids=template_ids,
                    max_templates=content_repo_max_templates,
                )
        except Exception as e:
            print(f"Content repo mapping fetch failed: {e}")

    assessment = {
        "assessed_at": datetime.now(timezone.utc).isoformat(),
        "workspace": {
            "subscription_id": subscription_id,
            "resource_group": resource_group,
            "workspace_name": workspace_name,
        },
    }
    if content_templates:
        assessment.update(_extract_installed_template_ids(content_templates))
    content_maps = _build_content_maps(content_templates, content_products, repo_mapping)
    assessment.update(assess_rules_and_templates(rules, templates, data_connectors, content_maps))

    os.makedirs(output_dir, exist_ok=True)
    fname = f"assessment_{workspace_name}.json"
    path = os.path.join(output_dir, fname)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(assessment, handle, indent=2)
    print(f"Saved assessment to {path}")
    return path
