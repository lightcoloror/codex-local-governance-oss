"""Example composition of a host policy decision and the quota gate."""

from provider_quota_state import board, fallback, update


def pre_invocation(*, state_path, providers, database=None, verified_user=None):
    state, _, _ = update(path=state_path, providers=providers, database=database,
                         user=verified_user)
    return board(state)


def pre_tool_use(prior_decision, *, target, state_path, providers,
                 database=None, verified_user=None, fallback_pool=()):
    """Pass the authorized provider ID extracted by the host, if applicable."""
    if prior_decision.get("decision") != "allow" or target not in providers:
        return prior_decision
    try:
        state, blocked, recent = update(
            path=state_path, providers=providers, database=database,
            user=verified_user, target=target,
        )
    except (OSError, TypeError, ValueError):
        return {"decision": "deny", "reason": "quota_state_unavailable"}
    if blocked is None:
        return prior_decision
    result = {"decision": "deny", "reason": blocked}
    alternate = fallback(state, recent, fallback_pool, target)
    if alternate is not None:
        result["suggested_target"] = alternate
    return result
