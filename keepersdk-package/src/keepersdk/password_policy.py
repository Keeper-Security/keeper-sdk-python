"""Effective ``generated_password_complexity`` enterprise policy and policy-compliant generation."""

import json
import logging
from typing import Any, Dict, Optional

from . import generator
from .authentication import keeper_auth


POLICY_ENFORCEMENT_NAME = 'generated_password_complexity'
DEFAULT_POLICY_DOMAIN = '_default_'
DEFAULT_GENERATED_PASSWORD_LENGTH = 20
MIN_GENERATED_PASSWORD_LENGTH = 8
MAX_GENERATED_PASSWORD_LENGTH = 99


def _policy_domains(policy: Dict[str, Any]) -> Optional[list]:
    domains = policy.get('domains')
    if isinstance(domains, str):
        return [domains]
    return domains if isinstance(domains, list) else None


def select_policy(raw_policy: Any) -> Optional[Dict[str, Any]]:
    """Decode the enforcement value and return the default generated-password policy.

    ``generated_password_complexity`` is delivered as a JSON string holding one
    policy object or a list of them. A policy's ``domains`` are website domains
    (matched against a record's URL), with ``_default_`` covering every other site.
    This returns the ``_default_`` policy, or the first policy without ``domains``;
    ``None`` when there is no usable policy.
    """
    if not raw_policy:
        return None
    try:
        decoded = raw_policy if isinstance(raw_policy, (dict, list)) else json.loads(raw_policy)
    except (TypeError, ValueError) as e:
        logging.warning('Unable to parse generated_password_complexity enterprise policy: %s', e)
        return None

    policies = [x for x in (decoded if isinstance(decoded, list) else [decoded]) if isinstance(x, dict)]
    if not policies:
        logging.warning('Invalid generated_password_complexity enterprise policy shape.')
        return None

    for policy in policies:
        domains = _policy_domains(policy)
        if domains and any(isinstance(d, str) and d.strip().lower() == DEFAULT_POLICY_DOMAIN for d in domains):
            return policy
    for policy in policies:
        if _policy_domains(policy) is None:
            return policy
    return None


def policy_from_enforcements(enforcements: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Select the effective policy from an ``AuthContext.enforcements`` map."""
    if not enforcements:
        return None
    return select_policy(enforcements.get(POLICY_ENFORCEMENT_NAME))


def get_generated_password_policy(auth: Optional[keeper_auth.KeeperAuth]) -> Optional[Dict[str, Any]]:
    """Return the signed-in user's effective generated-password policy, or ``None`` without one."""
    if auth is None:
        return None
    return policy_from_enforcements(auth.auth_context.enforcements)


def _category_minimum(policy: Dict[str, Any], name: str) -> Optional[int]:
    """Minimum count for a character category, or ``None`` when the policy does not require it."""
    if not policy.get(f'{name}-use'):
        return None
    try:
        minimum = int(policy.get(f'{name}-min', 0))
    except (TypeError, ValueError):
        minimum = 0
    return max(minimum, 1)


def create_password_generator(policy: Optional[Dict[str, Any]] = None,
                              length: Optional[int] = None) -> generator.KeeperPasswordGenerator:
    """Create a random-password generator that satisfies an enterprise policy.

    A category whose ``<name>-use`` is set must appear at least ``<name>-min`` times
    (at least once); other categories are allowed without a minimum. Symbols come from
    the policy's ``special`` characters. The password is at least the policy ``length``
    and long enough for all category minimums; an explicit ``length`` can only make it
    longer. Without a policy the plain generator is used.

    Raises ``ValueError`` when an explicit ``length`` is outside
    ``MIN_GENERATED_PASSWORD_LENGTH``..``MAX_GENERATED_PASSWORD_LENGTH``; no password
    is generated in that case.
    """
    if length is None:
        requested = DEFAULT_GENERATED_PASSWORD_LENGTH
    elif length < MIN_GENERATED_PASSWORD_LENGTH:
        raise ValueError(
            f'Password minimum length should be {MIN_GENERATED_PASSWORD_LENGTH} characters '
            f'or more (requested {length}).')
    elif length > MAX_GENERATED_PASSWORD_LENGTH:
        raise ValueError(
            f'Password maximum length should be {MAX_GENERATED_PASSWORD_LENGTH} characters '
            f'or less (requested {length}).')
    else:
        requested = length
    if not policy:
        return generator.KeeperPasswordGenerator(length=requested)

    lower = _category_minimum(policy, 'lower')
    upper = _category_minimum(policy, 'upper')
    digit = _category_minimum(policy, 'digit')
    special = _category_minimum(policy, 'special')

    required_length = sum(x for x in (lower, upper, digit, special) if x)
    try:
        policy_length = int(policy.get('length', 0))
    except (TypeError, ValueError):
        policy_length = 0
    special_characters = policy.get('special')
    if not isinstance(special_characters, str) or not special_characters:
        special_characters = generator.PW_SPECIAL_CHARACTERS

    return generator.KeeperPasswordGenerator(
        length=max(requested, policy_length, required_length),
        symbols=special,
        digits=digit,
        caps=upper,
        lower=lower,
        special_characters=special_characters)


def policy_allows_passphrase(policy: Optional[Dict[str, Any]]) -> bool:
    """Return whether the selected enterprise policy allows passphrases."""
    return not policy or policy.get('passphrase-allow') is not False
