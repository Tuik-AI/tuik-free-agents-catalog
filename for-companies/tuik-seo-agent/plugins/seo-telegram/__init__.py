"""Tuik SEO Telegram UX plugin facade."""

from __future__ import annotations

from ._callbacks import (
    handle_callback_query,
    inject_followup_message,
    install_callback_handler,
    is_authorized_update,
)
from ._cards import (
    build_budget_card,
    build_connect_google_card,
    build_help_card,
    build_missions_card,
    build_mode_card,
    build_reminders_card,
    build_sites_card,
    build_welcome_card,
    rows_to_markup,
)
from ._commands import (
    build_agent_prompt_for_command,
    handle_ptb_command,
    install_command_handlers,
    resolve_instant_card,
)
from ._constants import (
    ACTION_PROMPTS,
    PTB_GROUP_MINUS1_COMMANDS,
    REGISTER_PLUGIN_COMMANDS,
    SEO_PROFILE,
    TELEGRAM_MENU_COMMANDS,
)
from ._hooks import (
    is_owned_adapter,
    is_seo_profile,
    on_pre_gateway_dispatch,
    on_pre_llm_call,
    on_transform_llm_output,
    register,
    wire_telegram_ux,
)
from ._slack import (
    build_app_home_view,
    card_to_slack_blocks,
    handle_access_command,
    is_authorized_slack_user,
    is_owner_slack_user,
    make_slack_action_handler,
    markdown_to_slack_mrkdwn,
    wire_slack_ux,
)
from ._text import is_safe_media_line, markdown_to_telegram_html, sanitize_outbound_text

__all__ = [
    "ACTION_PROMPTS",
    "PTB_GROUP_MINUS1_COMMANDS",
    "REGISTER_PLUGIN_COMMANDS",
    "SEO_PROFILE",
    "TELEGRAM_MENU_COMMANDS",
    "build_agent_prompt_for_command",
    "build_budget_card",
    "build_connect_google_card",
    "build_help_card",
    "build_missions_card",
    "build_mode_card",
    "build_reminders_card",
    "build_sites_card",
    "build_welcome_card",
    "handle_callback_query",
    "handle_ptb_command",
    "inject_followup_message",
    "install_callback_handler",
    "install_command_handlers",
    "is_authorized_update",
    "is_owned_adapter",
    "is_safe_media_line",
    "is_seo_profile",
    "markdown_to_telegram_html",
    "on_pre_gateway_dispatch",
    "on_pre_llm_call",
    "on_transform_llm_output",
    "register",
    "resolve_instant_card",
    "rows_to_markup",
    "sanitize_outbound_text",
    "wire_telegram_ux",
]
