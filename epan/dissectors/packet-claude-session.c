/* packet-claude-session.c
 * Routines for Claude Code session transcript dissection
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 2027 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
 * Claude Code session transcripts (~/.claude/projects/<project>/<session>.jsonl)
 * are JSON Lines. The format is not documented officially; the fields below
 * were taken from observed transcripts, and more can be added to
 * the tables below as they turn up.
 * Each record is one packet, read by the "JSON Log" file reader in
 * wiretap/json_log.c and handed to the JSON dissector, which offers it to
 * this dissector through the "json" heuristic table.
 *
 * Known fields have typed, filterable items named after the JSON path
 * ("claude.message.usage.input_tokens"). Everything else is shown as text.
 * Object keys that look like "toolu_<id>" are tool use IDs; they are
 * shown as "Tool use: <id>", with the contents of the object beneath.
 */

#include "config.h"
#define WS_LOG_DOMAIN "claude-session"

#include <wireshark.h>

#include <epan/packet.h>
#include <wsutil/str_util.h>
#include <wsutil/unicode-utils.h>
#include <epan/proto.h>
#include <epan/prefs.h>
#include <epan/proto_data.h>
#include <epan/conversation.h>
#include <epan/expert.h>
#include <epan/unit_strings.h>
#include <epan/stats_tree.h>
#include <epan/tap.h>
#include <epan/wmem_scopes.h>
#include <wsutil/wmem/wmem_user_cb.h>
#include <wsutil/wsjson.h>
#include <wsutil/strtoi.h>

#include "packet-json.h"

/* Fields, for each path in the transcript. */
typedef struct {
    const char *path;   /* JSON path, no array markers; toolu_* and modelUsage.* wildcarded */
    const char *abbrev;
    const char *name;
    enum ftenum type;
    int display;
    const void *strings;        /* Units, for BASE_UNIT_STRING */
} claude_field_def_t;

/*
 * Claude's session log format is undocumented. These were discovered from
 * a small sample of logs, but should hopefully be useful. Each entry consists
 * of JSON path, a filter abbrev, filter name, type, display format, and display
 * info. JSON paths do not support array markers; toolu_* and modelUsage.* stand
 * for a tool use ID and a model name.
 *
 * Scalars (strings, numbers and booleans), groups (objects and arrays) and
 * null values are in separate tables, and a path is looked up in the table
 * that matches the value. A field that can be null as well as a value has a
 * row in two tables, and so does one that is a scalar in some records and a
 * group in others (the group's abbrev ends in ".container", the null's in
 * ".null").
 * Numbers that are durations get BASE_UNIT_STRING and a UNS(&units_...);
 * timestamps are FT_ABSOLUTE_TIME. Abbrevs have to be unique; the
 * dissector fails to register otherwise.
 */

static const claude_field_def_t claude_scalar_field_defs[] = {
    { "account", "claude.account", "Account", FT_STRING, BASE_NONE, NULL },
    { "advisorModel", "claude.advisor_model", "Advisor model", FT_STRING, BASE_NONE, NULL },
    { "agentId", "claude.agent_id", "Agent ID", FT_STRING, BASE_NONE, NULL },
    { "agentName", "claude.agent_name", "Agent name", FT_STRING, BASE_NONE, NULL },
    { "aiTitle", "claude.ai_title", "AI title", FT_STRING, BASE_NONE, NULL },
    { "apiBlockIndex", "claude.api_block_index", "API block index", FT_INT64, BASE_DEC, NULL },
    { "atis", "claude.atis", "ATIS", FT_STRING, BASE_NONE, NULL },
    { "attachment.accountMemoryBatch", "claude.attachment.account_memory_batch", "Account memory batch", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.accountUuid", "claude.attachment.account_uuid", "Account UUID", FT_STRING, BASE_NONE, NULL },
    { "attachment.addedBlocks", "claude.attachment.added_blocks", "Added blocks", FT_STRING, BASE_NONE, NULL },
    { "attachment.addedLines", "claude.attachment.added_lines", "Added lines", FT_STRING, BASE_NONE, NULL },
    { "attachment.addedNames", "claude.attachment.added_names", "Added names", FT_STRING, BASE_NONE, NULL },
    { "attachment.addedServerInstructions", "claude.attachment.added_server_instructions", "Added server instructions", FT_STRING, BASE_NONE, NULL },
    { "attachment.addedTypes", "claude.attachment.added_types", "Added types", FT_STRING, BASE_NONE, NULL },
    { "attachment.approvalWording", "claude.attachment.approval_wording", "Approval wording", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.autoModeConsentFlow", "claude.attachment.auto_mode_consent_flow", "Auto mode consent flow", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.bashFirst", "claude.attachment.bash_first", "Bash first", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.bashFirstSteer", "claude.attachment.bash_first_steer", "Bash first steer", FT_STRING, BASE_NONE, NULL },
    { "attachment.builtInTypes", "claude.attachment.built_in_types", "Built-in types", FT_STRING, BASE_NONE, NULL },
    { "attachment.bypass", "claude.attachment.bypass", "Bypass", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.changed", "claude.attachment.changed", "Changed", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.changes.field", "claude.attachment.changes.field", "Field", FT_STRING, BASE_NONE, NULL },
    { "attachment.changes.from", "claude.attachment.changes.from", "From", FT_STRING, BASE_NONE, NULL },
    { "attachment.cliPrefix", "claude.attachment.cli_prefix", "CLI prefix", FT_STRING, BASE_NONE, NULL },
    { "attachment.commandMode", "claude.attachment.command_mode", "Command mode", FT_STRING, BASE_NONE, NULL },
    { "attachment.commit", "claude.attachment.commit", "Commit", FT_STRING, BASE_NONE, NULL },
    { "attachment.content", "claude.attachment.content", "Content", FT_STRING, BASE_NONE, NULL },
    { "attachment.context.gitStatus", "claude.attachment.context.git_status", "Git status", FT_STRING, BASE_NONE, NULL },
    { "attachment.context.userEmail", "claude.attachment.context.user_email", "User email", FT_STRING, BASE_NONE, NULL },
    { "attachment.contextRendering", "claude.attachment.context_rendering", "Context rendering", FT_STRING, BASE_NONE, NULL },
    { "attachment.cutAtBoundary", "claude.attachment.cut_at_boundary", "Cut at boundary", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.date", "claude.attachment.date", "Date", FT_STRING, BASE_NONE, NULL },
    { "attachment.delivery_id", "claude.attachment.delivery_id", "Delivery ID", FT_STRING, BASE_NONE, NULL },
    { "attachment.digests", "claude.attachment.digests", "Digests", FT_STRING, BASE_NONE, NULL },
    { "attachment.displayPath", "claude.attachment.display_path", "Display path", FT_STRING, BASE_NONE, NULL },
    { "attachment.echoWireToolInputs", "claude.attachment.echo_wire_tool_inputs", "Echo wire tool inputs", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.entries.defer_loading", "claude.attachment.entries.defer_loading", "Defer loading", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.entries.description", "claude.attachment.entries.description", "Description", FT_STRING, BASE_NONE, NULL },
    { "attachment.entries.eager_input_streaming", "claude.attachment.entries.eager_input_streaming", "Eager input streaming", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.entries.name", "claude.attachment.entries.name", "Name", FT_STRING, BASE_NONE, NULL },
    { "attachment.filename", "claude.attachment.filename", "Filename", FT_STRING, BASE_NONE, NULL },
    { "attachment.files.content", "claude.attachment.files.content", "Content", FT_STRING, BASE_NONE, NULL },
    { "attachment.files.path", "claude.attachment.files.path", "Path", FT_STRING, BASE_NONE, NULL },
    { "attachment.files.type", "claude.attachment.files.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "attachment.finishExposedWork", "claude.attachment.finish_exposed_work", "Finish exposed work", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.hookEvent", "claude.attachment.hook_event", "Hook event", FT_STRING, BASE_NONE, NULL },
    { "attachment.hookKinds", "claude.attachment.hook_kinds", "Hook kinds", FT_STRING, BASE_NONE, NULL },
    { "attachment.hookName", "claude.attachment.hook_name", "Hook name", FT_STRING, BASE_NONE, NULL },
    { "attachment.humanTurn", "claude.attachment.human_turn", "Human turn", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.identity.knowledgeCutoff", "claude.attachment.identity.knowledge_cutoff", "Knowledge cutoff", FT_STRING, BASE_NONE, NULL },
    { "attachment.identity.marketingName", "claude.attachment.identity.marketing_name", "Marketing name", FT_STRING, BASE_NONE, NULL },
    { "attachment.identity.modelId", "claude.attachment.identity.model_id", "Model ID", FT_STRING, BASE_NONE, NULL },
    { "attachment.inlineTools", "claude.attachment.inline_tools", "Inline tools", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.isInitial", "claude.attachment.is_initial", "Is initial", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.keptReminders", "claude.attachment.kept_reminders", "Kept reminders", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.leadingTools", "claude.attachment.leading_tools", "Leading tools", FT_STRING, BASE_NONE, NULL },
    { "attachment.managedCommit", "claude.attachment.managed_commit", "Managed commit", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.managedPr", "claude.attachment.managed_pr", "Managed PR", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.names", "claude.attachment.names", "Names", FT_STRING, BASE_NONE, NULL },
    { "attachment.organizationUuid", "claude.attachment.organization_uuid", "Organization UUID", FT_STRING, BASE_NONE, NULL },
    { "attachment.origin.kind", "claude.attachment.origin.kind", "Kind", FT_STRING, BASE_NONE, NULL },
    { "attachment.origin.producer", "claude.attachment.origin.producer", "Producer", FT_STRING, BASE_NONE, NULL },
    { "attachment.pr", "claude.attachment.pr", "PR", FT_STRING, BASE_NONE, NULL },
    { "attachment.prompt", "claude.attachment.prompt", "Prompt", FT_STRING, BASE_NONE, NULL },
    { "attachment.reason", "claude.attachment.reason", "Reason", FT_STRING, BASE_NONE, NULL },
    { "attachment.reminderFold", "claude.attachment.reminder_fold", "Reminder fold", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.rereadEntry.contentHash", "claude.attachment.reread_entry.content_hash", "Content hash", FT_STRING, BASE_NONE, NULL },
    { "attachment.rereadEntry.contentLength", "claude.attachment.reread_entry.content_length", "Content length", FT_INT64, BASE_DEC, NULL },
    { "attachment.rereadEntry.timestamp", "claude.attachment.reread_entry.timestamp", "Timestamp", FT_ABSOLUTE_TIME, ABSOLUTE_TIME_UTC, NULL },
    { "attachment.runId", "claude.attachment.run_id", "Run ID", FT_STRING, BASE_NONE, NULL },
    { "attachment.sendUserFileHint", "claude.attachment.send_user_file_hint", "Send user file hint", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.showConcurrencyNote", "claude.attachment.show_concurrency_note", "Show concurrency note", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.skillCount", "claude.attachment.skill_count", "Skill count", FT_INT64, BASE_DEC, NULL },
    { "attachment.snapshot.additionalWorkingDirectories", "claude.attachment.snapshot.additional_working_directories", "Additional working directories", FT_STRING, BASE_NONE, NULL },
    { "attachment.snapshot.isGitRepo", "claude.attachment.snapshot.is_git_repo", "Is git repo", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.snapshot.isWorktree", "claude.attachment.snapshot.is_worktree", "Is worktree", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.snapshot.osVersion", "claude.attachment.snapshot.os_version", "OS version", FT_STRING, BASE_NONE, NULL },
    { "attachment.snapshot.platform", "claude.attachment.snapshot.platform", "Platform", FT_STRING, BASE_NONE, NULL },
    { "attachment.snapshot.scratchpadDirectory", "claude.attachment.snapshot.scratchpad_directory", "Scratchpad directory", FT_STRING, BASE_NONE, NULL },
    { "attachment.snapshot.shell", "claude.attachment.snapshot.shell", "Shell", FT_STRING, BASE_NONE, NULL },
    { "attachment.snapshot.workingDirectory", "claude.attachment.snapshot.working_directory", "Working directory", FT_STRING, BASE_NONE, NULL },
    { "attachment.snippet", "claude.attachment.snippet", "Snippet", FT_STRING, BASE_NONE, NULL },
    { "attachment.source_uuid", "claude.attachment.source_uuid", "Source UUID", FT_STRING, BASE_NONE, NULL },
    { "attachment.steerOnly", "claude.attachment.steer_only", "Steer only", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.stopOwnProgramsOnly", "claude.attachment.stop_own_programs_only", "Stop own programs only", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.surfacedNames", "claude.attachment.surfaced_names", "Surfaced names", FT_STRING, BASE_NONE, NULL },
    { "attachment.systemPrompt", "claude.attachment.system_prompt", "System prompt", FT_STRING, BASE_NONE, NULL },
    { "attachment.systemTurns", "claude.attachment.system_turns", "System turns", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.systemTurnsAnsweredBy", "claude.attachment.system_turns_answered_by", "System turns answered by", FT_STRING, BASE_NONE, NULL },
    { "attachment.text", "claude.attachment.text", "Text", FT_STRING, BASE_NONE, NULL },
    { "attachment.timestamp", "claude.attachment.timestamp", "Timestamp", FT_ABSOLUTE_TIME, ABSOLUTE_TIME_UTC, NULL },
    { "attachment.toolChangeHeader", "claude.attachment.tool_change_header", "Tool change header", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.toolInputCopies.copy", "claude.attachment.tool_input_copies.copy", "Copy", FT_STRING, BASE_NONE, NULL },
    { "attachment.toolInputCopies.id", "claude.attachment.tool_input_copies.id", "ID", FT_STRING, BASE_NONE, NULL },
    { "attachment.toolUseID", "claude.attachment.tool_use", "Tool use ID", FT_STRING, BASE_NONE, NULL },
    { "attachment.tools.description", "claude.attachment.tools.description", "Description", FT_STRING, BASE_NONE, NULL },
    { "attachment.tools.name", "claude.attachment.tools.name", "Name", FT_STRING, BASE_NONE, NULL },
    { "attachment.tools.schema.description", "claude.attachment.tools.schema.description", "Description", FT_STRING, BASE_NONE, NULL },
    { "attachment.tools.schema.eager_input_streaming", "claude.attachment.tools.schema.eager_input_streaming", "Eager input streaming", FT_BOOLEAN, BASE_NONE, NULL },
    { "attachment.tools.schema.name", "claude.attachment.tools.schema.name", "Name", FT_STRING, BASE_NONE, NULL },
    { "attachment.tools.server", "claude.attachment.tools.server", "Server", FT_STRING, BASE_NONE, NULL },
    { "attachment.type", "claude.attachment.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "attributionAgent", "claude.attribution_agent", "Attribution agent", FT_STRING, BASE_NONE, NULL },
    { "attributionMcpServer", "claude.attribution_mcp_server", "Attribution MCP server", FT_STRING, BASE_NONE, NULL },
    { "attributionMcpTool", "claude.attribution_mcp_tool", "Attribution MCP tool", FT_STRING, BASE_NONE, NULL },
    { "backup.backupFileName", "claude.backup.backup_file_name", "Backup file name", FT_STRING, BASE_NONE, NULL },
    { "backup.backupTime", "claude.backup.backup_time", "Backup time", FT_ABSOLUTE_TIME, ABSOLUTE_TIME_UTC, NULL },
    { "backup.realParentDir", "claude.backup.real_parent_dir", "Real parent dir", FT_STRING, BASE_NONE, NULL },
    { "backup.version", "claude.backup.version", "Version", FT_INT64, BASE_DEC, NULL },
    { "base", "claude.base", "Base", FT_STRING, BASE_NONE, NULL },
    { "bashEditDiff.changedFiles", "claude.bash_edit_diff.changed_files", "Changed files", FT_STRING, BASE_NONE, NULL },
    { "bashEditDiff.changedLines.added", "claude.bash_edit_diff.changed_lines.added", "Added", FT_INT64, BASE_DEC, NULL },
    { "bashEditDiff.changedLines.removed", "claude.bash_edit_diff.changed_lines.removed", "Removed", FT_INT64, BASE_DEC, NULL },
    { "bashEditDiff.files.filePath", "claude.bash_edit_diff.files.file_path", "File path", FT_STRING, BASE_NONE, NULL },
    { "bashEditDiff.files.hunks.lines", "claude.bash_edit_diff.files.hunks.lines", "Lines", FT_STRING, BASE_NONE, NULL },
    { "bashEditDiff.files.hunks.newLines", "claude.bash_edit_diff.files.hunks.new_lines", "New lines", FT_INT64, BASE_DEC, NULL },
    { "bashEditDiff.files.hunks.newStart", "claude.bash_edit_diff.files.hunks.new_start", "New start", FT_INT64, BASE_DEC, NULL },
    { "bashEditDiff.files.hunks.oldLines", "claude.bash_edit_diff.files.hunks.old_lines", "Old lines", FT_INT64, BASE_DEC, NULL },
    { "bashEditDiff.files.hunks.oldStart", "claude.bash_edit_diff.files.hunks.old_start", "Old start", FT_INT64, BASE_DEC, NULL },
    { "bashEditDiff.moreFiles", "claude.bash_edit_diff.more_files", "More files", FT_INT64, BASE_DEC, NULL },
    { "bashEditDiff.screened", "claude.bash_edit_diff.screened", "Screened", FT_BOOLEAN, BASE_NONE, NULL },
    { "cacheControl.path", "claude.cache_control.path", "Path", FT_INT64, BASE_DEC, NULL },
    { "cacheControl.value.scope", "claude.cache_control.value.scope", "Scope", FT_STRING, BASE_NONE, NULL },
    { "cacheControl.value.ttl", "claude.cache_control.value.ttl", "TTL", FT_STRING, BASE_NONE, NULL },
    { "cacheControl.value.type", "claude.cache_control.value.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "clientPlatform", "claude.client_platform", "Client platform", FT_STRING, BASE_NONE, NULL },
    { "commandRun.args", "claude.command_run.args", "Args", FT_STRING, BASE_NONE, NULL },
    { "commandRun.command", "claude.command_run.command", "Command", FT_STRING, BASE_NONE, NULL },
    { "commandUuid", "claude.command_uuid", "Command UUID", FT_STRING, BASE_NONE, NULL },
    { "compactMetadata.cumulativeDroppedTokens", "claude.compact_metadata.cumulative_dropped_tokens", "Cumulative dropped tokens", FT_INT64, BASE_DEC, NULL },
    { "compactMetadata.durationMs", "claude.compact_metadata.duration_ms", "Duration", FT_INT64, BASE_DEC | BASE_UNIT_STRING, UNS(&units_milliseconds) },
    { "compactMetadata.postTokens", "claude.compact_metadata.post_tokens", "Post tokens", FT_INT64, BASE_DEC, NULL },
    { "compactMetadata.preCompactDiscoveredTools", "claude.compact_metadata.pre_compact_discovered_tools", "Pre-compact discovered tools", FT_STRING, BASE_NONE, NULL },
    { "compactMetadata.preTokens", "claude.compact_metadata.pre_tokens", "Pre tokens", FT_INT64, BASE_DEC, NULL },
    { "compactMetadata.precomputed", "claude.compact_metadata.precomputed", "Precomputed", FT_BOOLEAN, BASE_NONE, NULL },
    { "compactMetadata.trigger", "claude.compact_metadata.trigger", "Trigger", FT_STRING, BASE_NONE, NULL },
    { "content", "claude.content", "Content", FT_STRING, BASE_NONE, NULL },
    { "credential", "claude.credential", "Credential", FT_STRING, BASE_NONE, NULL },
    { "customTitle", "claude.custom_title", "Custom title", FT_STRING, BASE_NONE, NULL },
    { "cwd", "claude.cwd", "CWD", FT_STRING, BASE_NONE, NULL },
    { "dataFlowOn", "claude.data_flow_on", "Data flow on", FT_BOOLEAN, BASE_NONE, NULL },
    { "deliveryId", "claude.delivery_id", "Delivery ID", FT_STRING, BASE_NONE, NULL },
    { "echoWireToolInputs", "claude.echo_wire_tool_inputs", "Echo wire tool inputs", FT_BOOLEAN, BASE_NONE, NULL },
    { "effort", "claude.effort", "Effort", FT_STRING, BASE_NONE, NULL },
    { "entrypoint", "claude.entrypoint", "Entrypoint", FT_STRING, BASE_NONE, NULL },
    { "gitBranch", "claude.git_branch", "Git branch", FT_STRING, BASE_NONE, NULL },
    { "hasOutput", "claude.has_output", "Has output", FT_BOOLEAN, BASE_NONE, NULL },
    { "hasUnknownModelCost", "claude.has_unknown_model_cost", "Has unknown model cost", FT_BOOLEAN, BASE_NONE, NULL },
    { "hash", "claude.hash", "Hash", FT_STRING, BASE_NONE, NULL },
    { "hookCount", "claude.hook_count", "Hook count", FT_INT64, BASE_DEC, NULL },
    { "hookInfos.command", "claude.hook_infos.command", "Command", FT_STRING, BASE_NONE, NULL },
    { "hookInfos.durationMs", "claude.hook_infos.duration_ms", "Duration ms", FT_INT64, BASE_DEC | BASE_UNIT_STRING, UNS(&units_milliseconds) },
    { "id", "claude.id", "ID", FT_STRING, BASE_NONE, NULL },
    { "input.command", "claude.input.command", "Command", FT_STRING, BASE_NONE, NULL },
    { "input.description", "claude.input.description", "Description", FT_STRING, BASE_NONE, NULL },
    { "isApiErrorMessage", "claude.is_api_error_message", "Is API error message", FT_BOOLEAN, BASE_NONE, NULL },
    { "isMeta", "claude.is_meta", "Is meta", FT_BOOLEAN, BASE_NONE, NULL },
    { "isSidechain", "claude.is_sidechain", "Is sidechain", FT_BOOLEAN, BASE_NONE, NULL },
    { "isSnapshotUpdate", "claude.is_snapshot_update", "Is snapshot update", FT_BOOLEAN, BASE_NONE, NULL },
    { "keep", "claude.keep", "Keep", FT_INT64, BASE_DEC, NULL },
    { "lastPrompt", "claude.last_prompt", "Last prompt", FT_STRING, BASE_NONE, NULL },
    { "lastRowUuid", "claude.last_row_uuid", "Last row UUID", FT_STRING, BASE_NONE, NULL },
    { "leafUuid", "claude.leaf_uuid", "Leaf UUID", FT_STRING, BASE_NONE, NULL },
    { "level", "claude.level", "Level", FT_STRING, BASE_NONE, NULL },
    { "madeBy", "claude.made_by", "Made by", FT_STRING, BASE_NONE, NULL },
    { "mayBeFromLink", "claude.may_be_from_link", "May be from link", FT_BOOLEAN, BASE_NONE, NULL },
    { "mcpMeta._meta.claude/endTurn", "claude.mcp_meta.meta.claude_end_turn", "Claude end turn", FT_BOOLEAN, BASE_NONE, NULL },
    { "message.content", "claude.message.content", "Content", FT_STRING, BASE_NONE, NULL },
    { "message.content.caller.type", "claude.message.content.caller.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "message.content.content", "claude.message.content.content", "Content", FT_STRING, BASE_NONE, NULL },
    { "message.content.content.source.data", "claude.message.content.content.source.data", "Data", FT_STRING, BASE_NONE, NULL },
    { "message.content.content.source.media_type", "claude.message.content.content.source.media_type", "Media type", FT_STRING, BASE_NONE, NULL },
    { "message.content.content.source.type", "claude.message.content.content.source.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "message.content.content.text", "claude.message.content.content.text", "Text", FT_STRING, BASE_NONE, NULL },
    { "message.content.content.tool_name", "claude.message.content.content.tool_name", "Tool name", FT_STRING, BASE_NONE, NULL },
    { "message.content.content.type", "claude.message.content.content.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "message.content.id", "claude.message.content.id", "ID", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.__unparsedToolInput.len", "claude.message.content.input.unparsed_tool_input.len", "Len", FT_INT64, BASE_DEC, NULL },
    { "message.content.input.__unparsedToolInput.raw", "claude.message.content.input.unparsed_tool_input.raw", "Raw", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.actions.action", "claude.message.content.input.actions.action", "Action", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.actions.label", "claude.message.content.input.actions.label", "Label", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.actions.message", "claude.message.content.input.actions.message", "Message", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.ask", "claude.message.content.input.ask", "Ask", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.blocked", "claude.message.content.input.blocked", "Blocked", FT_BOOLEAN, BASE_NONE, NULL },
    { "message.content.input.command", "claude.message.content.input.command", "Command", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.content", "claude.message.content.input.content", "Content", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.cwd", "claude.message.content.input.cwd", "CWD", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.delaySeconds", "claude.message.content.input.delay_seconds", "Delay seconds", FT_INT64, BASE_DEC | BASE_UNIT_STRING, UNS(&units_seconds) },
    { "message.content.input.description", "claude.message.content.input.description", "Description", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.file_path", "claude.message.content.input.file_path", "File path", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.items.content", "claude.message.content.input.items.content", "Content", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.items.status", "claude.message.content.input.items.status", "Status", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.limit", "claude.message.content.input.limit", "Limit", FT_INT64, BASE_DEC, NULL },
    { "message.content.input.lines", "claude.message.content.input.lines", "Lines", FT_INT64, BASE_DEC, NULL },
    { "message.content.input.max_results", "claude.message.content.input.max_results", "Max results", FT_INT64, BASE_DEC, NULL },
    { "message.content.input.new_string", "claude.message.content.input.new_string", "New string", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.noop", "claude.message.content.input.noop", "Noop", FT_BOOLEAN, BASE_NONE, NULL },
    { "message.content.input.offset", "claude.message.content.input.offset", "Offset", FT_INT64, BASE_DEC, NULL },
    { "message.content.input.old_string", "claude.message.content.input.old_string", "Old string", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.path", "claude.message.content.input.path", "Path", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.prompt", "claude.message.content.input.prompt", "Prompt", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.query", "claude.message.content.input.query", "Query", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.questions.header", "claude.message.content.input.questions.header", "Header", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.questions.multiSelect", "claude.message.content.input.questions.multi_select", "Multi select", FT_BOOLEAN, BASE_NONE, NULL },
    { "message.content.input.questions.options.description", "claude.message.content.input.questions.options.description", "Description", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.questions.options.label", "claude.message.content.input.questions.options.label", "Label", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.questions.question", "claude.message.content.input.questions.question", "Question", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.reason", "claude.message.content.input.reason", "Reason", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.recap", "claude.message.content.input.recap", "Recap", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.replace_all", "claude.message.content.input.replace_all", "Replace all", FT_BOOLEAN, BASE_NONE, NULL },
    { "message.content.input.run_in_background", "claude.message.content.input.run_in_background", "Run in background", FT_BOOLEAN, BASE_NONE, NULL },
    { "message.content.input.scope", "claude.message.content.input.scope", "Scope", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.subagent_type", "claude.message.content.input.subagent_type", "Subagent type", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.tab_id", "claude.message.content.input.tab_id", "Tab ID", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.timeout", "claude.message.content.input.timeout", "Timeout", FT_INT64, BASE_DEC, NULL },
    { "message.content.input.title", "claude.message.content.input.title", "Title", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.url", "claude.message.content.input.url", "URL", FT_STRING, BASE_NONE, NULL },
    { "message.content.input.wait_for_output_ms", "claude.message.content.input.wait_for_output_ms", "Wait for output ms", FT_INT64, BASE_DEC | BASE_UNIT_STRING, UNS(&units_milliseconds) },
    { "message.content.is_error", "claude.message.content.is_error", "Is error", FT_BOOLEAN, BASE_NONE, NULL },
    { "message.content.name", "claude.message.content.name", "Name", FT_STRING, BASE_NONE, NULL },
    { "message.content.signature", "claude.message.content.signature", "Signature", FT_STRING, BASE_NONE, NULL },
    { "message.content.text", "claude.message.content.text", "Text", FT_STRING, BASE_NONE, NULL },
    { "message.content.thinking", "claude.message.content.thinking", "Thinking", FT_STRING, BASE_NONE, NULL },
    { "message.content.tool.name", "claude.message.content.tool.name", "Name", FT_STRING, BASE_NONE, NULL },
    { "message.content.tool.type", "claude.message.content.tool.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "message.content.tool_use_id", "claude.message.content.tool_use_id", "Tool use ID", FT_STRING, BASE_NONE, NULL },
    { "message.content.type", "claude.message.content.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "message.diagnostics.cache_miss_reason.cache_missed_input_tokens", "claude.message.diagnostics.cache_miss_reason.cache_missed_input_tokens", "Cache missed input tokens", FT_INT64, BASE_DEC, NULL },
    { "message.diagnostics.cache_miss_reason.type", "claude.message.diagnostics.cache_miss_reason.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "message.id", "claude.message.id", "ID", FT_STRING, BASE_NONE, NULL },
    { "message.model", "claude.message.model", "Model", FT_STRING, BASE_NONE, NULL },
    { "message.output_config.effort", "claude.message.output_config.effort", "Effort", FT_STRING, BASE_NONE, NULL },
    { "message.role", "claude.message.role", "Role", FT_STRING, BASE_NONE, NULL },
    { "message.stop_reason", "claude.message.stop_reason", "Stop reason", FT_STRING, BASE_NONE, NULL },
    { "message.stop_sequence", "claude.message.stop_sequence", "Stop sequence", FT_STRING, BASE_NONE, NULL },
    { "message.type", "claude.message.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "message.usage.cache_creation.ephemeral_1h_input_tokens", "claude.message.usage.cache_creation.ephemeral_1h_input_tokens", "Ephemeral 1h input tokens", FT_INT64, BASE_DEC, NULL },
    { "message.usage.cache_creation.ephemeral_5m_input_tokens", "claude.message.usage.cache_creation.ephemeral_5m_input_tokens", "Ephemeral 5m input tokens", FT_INT64, BASE_DEC, NULL },
    { "message.usage.cache_creation_input_tokens", "claude.message.usage.cache_creation_input_tokens", "Cache creation input tokens", FT_INT64, BASE_DEC, NULL },
    { "message.usage.cache_read_input_tokens", "claude.message.usage.cache_read_input_tokens", "Cache read input tokens", FT_INT64, BASE_DEC, NULL },
    { "message.usage.inference_geo", "claude.message.usage.inference_geo", "Inference geo", FT_STRING, BASE_NONE, NULL },
    { "message.usage.input_tokens", "claude.message.usage.input_tokens", "Input tokens", FT_INT64, BASE_DEC, NULL },
    { "message.usage.iterations.cache_creation.ephemeral_1h_input_tokens", "claude.message.usage.iterations.cache_creation.ephemeral_1h_input_tokens", "Ephemeral 1h input tokens", FT_INT64, BASE_DEC, NULL },
    { "message.usage.iterations.cache_creation.ephemeral_5m_input_tokens", "claude.message.usage.iterations.cache_creation.ephemeral_5m_input_tokens", "Ephemeral 5m input tokens", FT_INT64, BASE_DEC, NULL },
    { "message.usage.iterations.cache_creation_input_tokens", "claude.message.usage.iterations.cache_creation_input_tokens", "Cache creation input tokens", FT_INT64, BASE_DEC, NULL },
    { "message.usage.iterations.cache_read_input_tokens", "claude.message.usage.iterations.cache_read_input_tokens", "Cache read input tokens", FT_INT64, BASE_DEC, NULL },
    { "message.usage.iterations.input_tokens", "claude.message.usage.iterations.input_tokens", "Input tokens", FT_INT64, BASE_DEC, NULL },
    { "message.usage.iterations.output_tokens", "claude.message.usage.iterations.output_tokens", "Output tokens", FT_INT64, BASE_DEC, NULL },
    { "message.usage.iterations.type", "claude.message.usage.iterations.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "message.usage.output_tokens", "claude.message.usage.output_tokens", "Output tokens", FT_INT64, BASE_DEC, NULL },
    { "message.usage.output_tokens_details.thinking_tokens", "claude.message.usage.output_tokens_details.thinking_tokens", "Thinking tokens", FT_INT64, BASE_DEC, NULL },
    { "message.usage.server_tool_use.web_fetch_requests", "claude.message.usage.server_tool_use.web_fetch_requests", "Web fetch requests", FT_INT64, BASE_DEC, NULL },
    { "message.usage.server_tool_use.web_search_requests", "claude.message.usage.server_tool_use.web_search_requests", "Web search requests", FT_INT64, BASE_DEC, NULL },
    { "message.usage.service_tier", "claude.message.usage.service_tier", "Service tier", FT_STRING, BASE_NONE, NULL },
    { "message.usage.speed", "claude.message.usage.speed", "Speed", FT_STRING, BASE_NONE, NULL },
    { "messageId", "claude.message_id", "Message ID", FT_STRING, BASE_NONE, NULL },
    { "mode", "claude.mode", "Mode", FT_STRING, BASE_NONE, NULL },
    { "modelUsage.*.cacheCreationEphemeral1hInputTokens", "claude.model_usage.model.cache_creation_ephemeral1h_input_tokens", "Cache creation ephemeral1h input tokens", FT_INT64, BASE_DEC, NULL },
    { "modelUsage.*.cacheCreationEphemeral5mInputTokens", "claude.model_usage.model.cache_creation_ephemeral5m_input_tokens", "Cache creation ephemeral5m input tokens", FT_INT64, BASE_DEC, NULL },
    { "modelUsage.*.cacheCreationInputTokens", "claude.model_usage.model.cache_creation_input_tokens", "Cache creation input tokens", FT_INT64, BASE_DEC, NULL },
    { "modelUsage.*.cacheReadInputTokens", "claude.model_usage.model.cache_read_input_tokens", "Cache read input tokens", FT_INT64, BASE_DEC, NULL },
    { "modelUsage.*.costUSD", "claude.model_usage.model.cost_usd", "Cost USD", FT_DOUBLE, BASE_NONE, NULL },
    { "modelUsage.*.inputTokens", "claude.model_usage.model.input_tokens", "Input tokens", FT_INT64, BASE_DEC, NULL },
    { "modelUsage.*.outputTokens", "claude.model_usage.model.output_tokens", "Output tokens", FT_INT64, BASE_DEC, NULL },
    { "modelUsage.*.thinkingTokens", "claude.model_usage.model.thinking_tokens", "Thinking tokens", FT_INT64, BASE_DEC, NULL },
    { "modelUsage.*.webSearchRequests", "claude.model_usage.model.web_search_requests", "Web search requests", FT_INT64, BASE_DEC, NULL },
    { "name", "claude.name", "Name", FT_STRING, BASE_NONE, NULL },
    { "operation", "claude.operation", "Operation", FT_STRING, BASE_NONE, NULL },
    { "origin.kind", "claude.origin.kind", "Kind", FT_STRING, BASE_NONE, NULL },
    { "origin.producer", "claude.origin.producer", "Producer", FT_STRING, BASE_NONE, NULL },
    { "origin.runId", "claude.origin.run_id", "Run ID", FT_STRING, BASE_NONE, NULL },
    { "params.anthropic_beta", "claude.params.anthropic_beta", "Anthropic beta", FT_STRING, BASE_NONE, NULL },
    { "params.betas", "claude.params.betas", "Betas", FT_STRING, BASE_NONE, NULL },
    { "params.context_management.edits.keep", "claude.params.context_management.edits.keep", "Keep", FT_STRING, BASE_NONE, NULL },
    { "params.context_management.edits.type", "claude.params.context_management.edits.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "params.max_tokens", "claude.params.max_tokens", "Max tokens", FT_INT64, BASE_DEC, NULL },
    { "params.model", "claude.params.model", "Model", FT_STRING, BASE_NONE, NULL },
    { "params.output_config.effort", "claude.params.output_config.effort", "Effort", FT_STRING, BASE_NONE, NULL },
    { "params.thinking.display", "claude.params.thinking.display", "Display", FT_STRING, BASE_NONE, NULL },
    { "params.thinking.type", "claude.params.thinking.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "parentUuid", "claude.parent_uuid", "Parent UUID", FT_STRING, BASE_NONE, NULL },
    { "perTurnEffort", "claude.per_turn_effort", "Per turn effort", FT_STRING, BASE_NONE, NULL },
    { "permissionDecision.classifierCategory", "claude.permission_decision.classifier_category", "Classifier category", FT_STRING, BASE_NONE, NULL },
    { "permissionDecision.decision", "claude.permission_decision.decision", "Decision", FT_STRING, BASE_NONE, NULL },
    { "permissionDecision.grantScope", "claude.permission_decision.grant_scope", "Grant scope", FT_STRING, BASE_NONE, NULL },
    { "permissionDecision.reasonCode", "claude.permission_decision.reason_code", "Reason code", FT_STRING, BASE_NONE, NULL },
    { "permissionDecision.reasonType", "claude.permission_decision.reason_type", "Reason type", FT_STRING, BASE_NONE, NULL },
    { "permissionDecision.ruleSource", "claude.permission_decision.rule_source", "Rule source", FT_STRING, BASE_NONE, NULL },
    { "permissionDecision.source", "claude.permission_decision.source", "Source", FT_STRING, BASE_NONE, NULL },
    { "permissionMode", "claude.permission_mode", "Permission mode", FT_STRING, BASE_NONE, NULL },
    { "preventedContinuation", "claude.prevented_continuation", "Prevented continuation", FT_BOOLEAN, BASE_NONE, NULL },
    { "promptCacheRequested", "claude.prompt_cache_requested", "Prompt cache requested", FT_STRING, BASE_NONE, NULL },
    { "promptId", "claude.prompt_id", "Prompt ID", FT_STRING, BASE_NONE, NULL },
    { "promptSource", "claude.prompt_source", "Prompt source", FT_STRING, BASE_NONE, NULL },
    { "promptUuid", "claude.prompt_uuid", "Prompt UUID", FT_STRING, BASE_NONE, NULL },
    { "provider", "claude.provider", "Provider", FT_STRING, BASE_NONE, NULL },
    { "querySource", "claude.query_source", "Query source", FT_STRING, BASE_NONE, NULL },
    { "queueSkipAttachments", "claude.queue_skip_attachments", "Queue skip attachments", FT_BOOLEAN, BASE_NONE, NULL },
    { "reason", "claude.reason", "Reason", FT_STRING, BASE_NONE, NULL },
    { "records.event_id", "claude.records.event_id", "Event ID", FT_STRING, BASE_NONE, NULL },
    { "records.listed", "claude.records.listed", "Listed", FT_STRING, BASE_NONE, NULL },
    { "records.mcp_tool_name", "claude.records.mcp_tool_name", "MCP tool name", FT_STRING, BASE_NONE, NULL },
    { "records.response_id", "claude.records.response_id", "Response ID", FT_STRING, BASE_NONE, NULL },
    { "records.server.id", "claude.records.server.id", "ID", FT_STRING, BASE_NONE, NULL },
    { "records.server.type", "claude.records.server.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "records.tool_name", "claude.records.tool_name", "Tool name", FT_STRING, BASE_NONE, NULL },
    { "records.tool_use_id", "claude.records.tool_use_id", "Tool use ID", FT_STRING, BASE_NONE, NULL },
    { "relocatedCwd", "claude.relocated_cwd", "Relocated CWD", FT_STRING, BASE_NONE, NULL },
    { "rendered.content", "claude.rendered.content", "Content", FT_STRING, BASE_NONE, NULL },
    { "renderedBesideToolResult", "claude.rendered_beside_tool_result", "Rendered beside tool result", FT_BOOLEAN, BASE_NONE, NULL },
    { "renderedInHumanTurn.content", "claude.rendered_in_human_turn.content", "Content", FT_STRING, BASE_NONE, NULL },
    { "renderedRole", "claude.rendered_role", "Rendered role", FT_STRING, BASE_NONE, NULL },
    { "requestDigest", "claude.request_digest", "Request digest", FT_STRING, BASE_NONE, NULL },
    { "requestId", "claude.request_id", "Request ID", FT_STRING, BASE_NONE, NULL },
    { "requestRef", "claude.request_ref", "Request ref", FT_STRING, BASE_NONE, NULL },
    { "requestSessionId", "claude.request_session_id", "Request session ID", FT_STRING, BASE_NONE, NULL },
    { "requestedModel", "claude.requested_model", "Requested model", FT_STRING, BASE_NONE, NULL },
    { "rowSource", "claude.row_source", "Row source", FT_STRING, BASE_NONE, NULL },
    { "sandboxed", "claude.sandboxed", "Sandboxed", FT_BOOLEAN, BASE_NONE, NULL },
    { "sentAtMs", "claude.sent_at_ms", "Sent at ms", FT_ABSOLUTE_TIME, ABSOLUTE_TIME_UTC, NULL },
    { "serverClassifierContext.context.git_state.branch", "claude.server_classifier_context.context.git_state.branch", "Branch", FT_STRING, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.cwd", "claude.server_classifier_context.context.git_state.cwd", "CWD", FT_STRING, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.default_branch", "claude.server_classifier_context.context.git_state.default_branch", "Default branch", FT_STRING, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.error", "claude.server_classifier_context.context.git_state.error", "Error", FT_STRING, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.root", "claude.server_classifier_context.context.git_state.root", "Root", FT_STRING, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.status.clean", "claude.server_classifier_context.context.git_state.status.clean", "Clean", FT_BOOLEAN, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.status.counts.modified", "claude.server_classifier_context.context.git_state.status.counts.modified", "Modified", FT_INT64, BASE_DEC, NULL },
    { "serverClassifierContext.context.git_state.status.counts.staged", "claude.server_classifier_context.context.git_state.status.counts.staged", "Staged", FT_INT64, BASE_DEC, NULL },
    { "serverClassifierContext.context.git_state.status.counts.untracked_normal", "claude.server_classifier_context.context.git_state.status.counts.untracked_normal", "Untracked normal", FT_INT64, BASE_DEC, NULL },
    { "serverClassifierContext.context.git_state.status.truncated", "claude.server_classifier_context.context.git_state.status.truncated", "Truncated", FT_BOOLEAN, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.visibility.origin.host", "claude.server_classifier_context.context.git_state.visibility.origin.host", "Host", FT_STRING, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.visibility.origin.remote", "claude.server_classifier_context.context.git_state.visibility.origin.remote", "Remote", FT_STRING, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.visibility.origin.visibility", "claude.server_classifier_context.context.git_state.visibility.origin.visibility", "Visibility", FT_STRING, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.visibility.push_remote", "claude.server_classifier_context.context.git_state.visibility.push_remote", "Push remote", FT_STRING, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.visibility.remotes.host", "claude.server_classifier_context.context.git_state.visibility.remotes.host", "Host", FT_STRING, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.visibility.remotes.name", "claude.server_classifier_context.context.git_state.visibility.remotes.name", "Name", FT_STRING, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.visibility.remotes.remote", "claude.server_classifier_context.context.git_state.visibility.remotes.remote", "Remote", FT_STRING, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.visibility.remotes.visibility", "claude.server_classifier_context.context.git_state.visibility.remotes.visibility", "Visibility", FT_STRING, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.visibility.visibility_cache.host", "claude.server_classifier_context.context.git_state.visibility.visibility_cache.host", "Host", FT_STRING, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.visibility.visibility_cache.remote", "claude.server_classifier_context.context.git_state.visibility.visibility_cache.remote", "Remote", FT_STRING, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.visibility.visibility_cache.visibility", "claude.server_classifier_context.context.git_state.visibility.visibility_cache.visibility", "Visibility", FT_STRING, BASE_NONE, NULL },
    { "serverClassifierContext.context.live_cwd", "claude.server_classifier_context.context.live_cwd", "Live CWD", FT_STRING, BASE_NONE, NULL },
    { "serverClassifierContext.context.platform", "claude.server_classifier_context.context.platform", "Platform", FT_STRING, BASE_NONE, NULL },
    { "serverClassifierContext.request", "claude.server_classifier_context.request", "Request", FT_STRING, BASE_NONE, NULL },
    { "serverClassifierRequest", "claude.server_classifier_request", "Server classifier request", FT_STRING, BASE_NONE, NULL },
    { "sessionId", "claude.session_id", "Session ID", FT_STRING, BASE_NONE, NULL },
    { "sessions.id", "claude.sessions.id", "ID", FT_STRING, BASE_NONE, NULL },
    { "sessions.started", "claude.sessions.started", "Started", FT_STRING, BASE_NONE, NULL },
    { "sessions.type", "claude.sessions.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "sessions.via", "claude.sessions.via", "Via", FT_STRING, BASE_NONE, NULL },
    { "shape.system.text", "claude.shape.system.text", "Text", FT_STRING, BASE_NONE, NULL },
    { "shape.system.type", "claude.shape.system.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "shape.tools.defer_loading", "claude.shape.tools.defer_loading", "Defer loading", FT_BOOLEAN, BASE_NONE, NULL },
    { "shape.tools.description", "claude.shape.tools.description", "Description", FT_STRING, BASE_NONE, NULL },
    { "shape.tools.eager_input_streaming", "claude.shape.tools.eager_input_streaming", "Eager input streaming", FT_BOOLEAN, BASE_NONE, NULL },
    { "shape.tools.model", "claude.shape.tools.model", "Model", FT_STRING, BASE_NONE, NULL },
    { "shape.tools.name", "claude.shape.tools.name", "Name", FT_STRING, BASE_NONE, NULL },
    { "shape.tools.type", "claude.shape.tools.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "shapeHash", "claude.shape_hash", "Shape hash", FT_STRING, BASE_NONE, NULL },
    { "snapshot.messageId", "claude.snapshot.message_id", "Message ID", FT_STRING, BASE_NONE, NULL },
    { "snapshot.timestamp", "claude.snapshot.timestamp", "Timestamp", FT_ABSOLUTE_TIME, ABSOLUTE_TIME_UTC, NULL },
    { "snapshotMessageId", "claude.snapshot_message_id", "Snapshot message ID", FT_STRING, BASE_NONE, NULL },
    { "sourceToolAssistantUUID", "claude.source_tool_assistant_uuid", "Source tool assistant UUID", FT_STRING, BASE_NONE, NULL },
    { "startTime", "claude.start_time", "Start time", FT_ABSOLUTE_TIME, ABSOLUTE_TIME_UTC, NULL },
    { "staysIfReplyIsCut", "claude.stays_if_reply_is_cut", "Stays if reply is cut", FT_BOOLEAN, BASE_NONE, NULL },
    { "stopReason", "claude.stop_reason", "Stop reason", FT_STRING, BASE_NONE, NULL },
    { "subtype", "claude.subtype", "Subtype", FT_STRING, BASE_NONE, NULL },
    { "tail", "claude.tail", "Tail", FT_STRING, BASE_NONE, NULL },
    { "thinkingDisplay", "claude.thinking_display", "Thinking display", FT_STRING, BASE_NONE, NULL },
    { "thinkingDurationMs", "claude.thinking_duration_ms", "Thinking duration ms", FT_INT64, BASE_DEC | BASE_UNIT_STRING, UNS(&units_milliseconds) },
    { "thread.previous_message_id", "claude.thread.previous_message_id", "Previous message ID", FT_STRING, BASE_NONE, NULL },
    { "thread.type", "claude.thread.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "timestamp", "claude.timestamp", "Timestamp", FT_ABSOLUTE_TIME, ABSOLUTE_TIME_UTC, NULL },
    { "toolDenialKind", "claude.tool_denial_kind", "Tool denial kind", FT_STRING, BASE_NONE, NULL },
    { "toolInputStreamMs", "claude.tool_input_stream_ms", "Tool input stream ms", FT_INT64, BASE_DEC | BASE_UNIT_STRING, UNS(&units_milliseconds) },
    { "toolResultFileRefusal.reason", "claude.tool_result_file_refusal.reason", "Reason", FT_STRING, BASE_NONE, NULL },
    { "toolResultScreened", "claude.tool_result_screened", "Tool result screened", FT_BOOLEAN, BASE_NONE, NULL },
    { "toolUseID", "claude.tool_use_id", "Tool use ID", FT_STRING, BASE_NONE, NULL },
    { "toolUseId", "claude.called_tool_use_id", "Tool use ID", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult", "claude.tool_use_result", "Tool use result", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.agentId", "claude.tool_use_result.agent_id", "Agent ID", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.backgroundCwdHint", "claude.tool_use_result.background_cwd_hint", "Background CWD hint", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.backgroundTaskId", "claude.tool_use_result.background_task_id", "Background task ID", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.backgroundedByUser", "claude.tool_use_result.backgrounded_by_user", "Backgrounded by user", FT_BOOLEAN, BASE_NONE, NULL },
    { "toolUseResult.bytes", "claude.tool_use_result.bytes", "Bytes", FT_INT64, BASE_DEC, NULL },
    { "toolUseResult.canReadOutputFile", "claude.tool_use_result.can_read_output_file", "Can read output file", FT_BOOLEAN, BASE_NONE, NULL },
    { "toolUseResult.code", "claude.tool_use_result.code", "Code", FT_INT64, BASE_DEC, NULL },
    { "toolUseResult.codeText", "claude.tool_use_result.code_text", "Code text", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.content", "claude.tool_use_result.content", "Content", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.contentNotInModelContext", "claude.tool_use_result.content_not_in_model_context", "Content not in model context", FT_BOOLEAN, BASE_NONE, NULL },
    { "toolUseResult.description", "claude.tool_use_result.description", "Description", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.durationMs", "claude.tool_use_result.duration_ms", "Duration ms", FT_INT64, BASE_DEC | BASE_UNIT_STRING, UNS(&units_milliseconds) },
    { "toolUseResult.durationSeconds", "claude.tool_use_result.duration_seconds", "Duration seconds", FT_DOUBLE, BASE_NONE | BASE_UNIT_STRING, UNS(&units_seconds) },
    { "toolUseResult.file.base64", "claude.tool_use_result.file.base64", "Base64", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.file.content", "claude.tool_use_result.file.content", "Content", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.file.dimensions.displayHeight", "claude.tool_use_result.file.dimensions.display_height", "Display height", FT_INT64, BASE_DEC, NULL },
    { "toolUseResult.file.dimensions.displayWidth", "claude.tool_use_result.file.dimensions.display_width", "Display width", FT_INT64, BASE_DEC, NULL },
    { "toolUseResult.file.dimensions.originalHeight", "claude.tool_use_result.file.dimensions.original_height", "Original height", FT_INT64, BASE_DEC, NULL },
    { "toolUseResult.file.dimensions.originalWidth", "claude.tool_use_result.file.dimensions.original_width", "Original width", FT_INT64, BASE_DEC, NULL },
    { "toolUseResult.file.filePath", "claude.tool_use_result.file.file_path", "File path", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.file.numLines", "claude.tool_use_result.file.num_lines", "Num lines", FT_INT64, BASE_DEC, NULL },
    { "toolUseResult.file.originalSize", "claude.tool_use_result.file.original_size", "Original size", FT_INT64, BASE_DEC, NULL },
    { "toolUseResult.file.startLine", "claude.tool_use_result.file.start_line", "Start line", FT_INT64, BASE_DEC, NULL },
    { "toolUseResult.file.totalLines", "claude.tool_use_result.file.total_lines", "Total lines", FT_INT64, BASE_DEC, NULL },
    { "toolUseResult.file.type", "claude.tool_use_result.file.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.filePath", "claude.tool_use_result.file_path", "File path", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.gitOperation.commit.branch", "claude.tool_use_result.git_operation.commit.branch", "Branch", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.gitOperation.commit.kind", "claude.tool_use_result.git_operation.commit.kind", "Kind", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.gitOperation.commit.sha", "claude.tool_use_result.git_operation.commit.sha", "SHA", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.interrupted", "claude.tool_use_result.interrupted", "Interrupted", FT_BOOLEAN, BASE_NONE, NULL },
    { "toolUseResult.isAsync", "claude.tool_use_result.is_async", "Is async", FT_BOOLEAN, BASE_NONE, NULL },
    { "toolUseResult.isImage", "claude.tool_use_result.is_image", "Is image", FT_BOOLEAN, BASE_NONE, NULL },
    { "toolUseResult.matches", "claude.tool_use_result.matches", "Matches", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.newString", "claude.tool_use_result.new_string", "New string", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.noOutputExpected", "claude.tool_use_result.no_output_expected", "No output expected", FT_BOOLEAN, BASE_NONE, NULL },
    { "toolUseResult.oldString", "claude.tool_use_result.old_string", "Old string", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.originalFile", "claude.tool_use_result.original_file", "Original file", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.outputFile", "claude.tool_use_result.output_file", "Output file", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.persistedOutputPath", "claude.tool_use_result.persisted_output_path", "Persisted output path", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.persistedOutputSize", "claude.tool_use_result.persisted_output_size", "Persisted output size", FT_INT64, BASE_DEC, NULL },
    { "toolUseResult.prompt", "claude.tool_use_result.prompt", "Prompt", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.query", "claude.tool_use_result.query", "Query", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.questions.header", "claude.tool_use_result.questions.header", "Header", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.questions.multiSelect", "claude.tool_use_result.questions.multi_select", "Multi select", FT_BOOLEAN, BASE_NONE, NULL },
    { "toolUseResult.questions.options.description", "claude.tool_use_result.questions.options.description", "Description", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.questions.options.label", "claude.tool_use_result.questions.options.label", "Label", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.questions.question", "claude.tool_use_result.questions.question", "Question", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.replaceAll", "claude.tool_use_result.replace_all", "Replace all", FT_BOOLEAN, BASE_NONE, NULL },
    { "toolUseResult.resolvedModel", "claude.tool_use_result.resolved_model", "Resolved model", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.result", "claude.tool_use_result.result", "Result", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.results", "claude.tool_use_result.results", "Results", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.results.content.title", "claude.tool_use_result.results.content.title", "Title", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.results.content.url", "claude.tool_use_result.results.content.url", "URL", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.results.tool_use_id", "claude.tool_use_result.results.tool_use_id", "Tool use ID", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.returnCodeInterpretation", "claude.tool_use_result.return_code_interpretation", "Return code interpretation", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.searchCount", "claude.tool_use_result.search_count", "Search count", FT_INT64, BASE_DEC, NULL },
    { "toolUseResult.staleReadFileStateHint", "claude.tool_use_result.stale_read_file_state_hint", "Stale read file state hint", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.staleRecovered", "claude.tool_use_result.stale_recovered", "Stale recovered", FT_BOOLEAN, BASE_NONE, NULL },
    { "toolUseResult.status", "claude.tool_use_result.status", "Status", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.stderr", "claude.tool_use_result.stderr", "Stderr", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.stdout", "claude.tool_use_result.stdout", "Stdout", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.structuredPatch.lines", "claude.tool_use_result.structured_patch.lines", "Lines", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.structuredPatch.newLines", "claude.tool_use_result.structured_patch.new_lines", "New lines", FT_INT64, BASE_DEC, NULL },
    { "toolUseResult.structuredPatch.newStart", "claude.tool_use_result.structured_patch.new_start", "New start", FT_INT64, BASE_DEC, NULL },
    { "toolUseResult.structuredPatch.oldLines", "claude.tool_use_result.structured_patch.old_lines", "Old lines", FT_INT64, BASE_DEC, NULL },
    { "toolUseResult.structuredPatch.oldStart", "claude.tool_use_result.structured_patch.old_start", "Old start", FT_INT64, BASE_DEC, NULL },
    { "toolUseResult.text", "claude.tool_use_result.text", "Text", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.timedOutAfterMs", "claude.tool_use_result.timed_out_after_ms", "Timed out after ms", FT_INT64, BASE_DEC | BASE_UNIT_STRING, UNS(&units_milliseconds) },
    { "toolUseResult.total_deferred_tools", "claude.tool_use_result.total_deferred_tools", "Total deferred tools", FT_INT64, BASE_DEC, NULL },
    { "toolUseResult.type", "claude.tool_use_result.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.url", "claude.tool_use_result.url", "URL", FT_STRING, BASE_NONE, NULL },
    { "toolUseResult.userModified", "claude.tool_use_result.user_modified", "User modified", FT_BOOLEAN, BASE_NONE, NULL },
    { "tools", "claude.tools", "Tools", FT_STRING, BASE_NONE, NULL },
    { "totalAPIDuration", "claude.total_apiduration", "Total API duration", FT_INT64, BASE_DEC, NULL },
    { "totalAPIDurationWithoutRetries", "claude.total_apiduration_without_retries", "Total API duration without retries", FT_INT64, BASE_DEC, NULL },
    { "totalCostUSD", "claude.total_cost_usd", "Total cost USD", FT_DOUBLE, BASE_NONE, NULL },
    { "totalDuration", "claude.total_duration", "Total duration", FT_INT64, BASE_DEC, NULL },
    { "totalLinesAdded", "claude.total_lines_added", "Total lines added", FT_INT64, BASE_DEC, NULL },
    { "totalLinesRemoved", "claude.total_lines_removed", "Total lines removed", FT_INT64, BASE_DEC, NULL },
    { "totalToolDuration", "claude.total_tool_duration", "Total tool duration", FT_INT64, BASE_DEC, NULL },
    { "trackingPath", "claude.tracking_path", "Tracking path", FT_STRING, BASE_NONE, NULL },
    { "turnAttributionKey", "claude.turn_attribution_key", "Turn attribution key", FT_STRING, BASE_NONE, NULL },
    { "turnOrigin", "claude.turn_origin", "Turn origin", FT_STRING, BASE_NONE, NULL },
    { "turnPosition.promptIndex", "claude.turn_position.prompt_index", "Prompt index", FT_INT64, BASE_DEC, NULL },
    { "turnPosition.turnIndex", "claude.turn_position.turn_index", "Turn index", FT_INT64, BASE_DEC, NULL },
    { "turnPromptId", "claude.turn_prompt_id", "Turn prompt ID", FT_STRING, BASE_NONE, NULL },
    { "type", "claude.type", "Type", FT_STRING, BASE_NONE, NULL },
    { "userType", "claude.user_type", "User type", FT_STRING, BASE_NONE, NULL },
    { "uuid", "claude.uuid", "UUID", FT_STRING, BASE_NONE, NULL },
    { "v", "claude.format_version", "Format version", FT_INT64, BASE_DEC, NULL },
    { "version", "claude.version", "Version", FT_STRING, BASE_NONE, NULL },
    { "wireIngestContext.toolu_*", "claude.wire_ingest_context.tool_use", "Tool use", FT_STRING, BASE_NONE, NULL },
    { "wireIngestContext.toolu_*.cwd", "claude.wire_ingest_context.tool_use.cwd", "CWD", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*", "claude.wire_tool_inputs.tool_use", "Tool use", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.actions.action", "claude.wire_tool_inputs.tool_use.actions.action", "Action", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.actions.label", "claude.wire_tool_inputs.tool_use.actions.label", "Label", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.actions.message", "claude.wire_tool_inputs.tool_use.actions.message", "Message", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.advance", "claude.wire_tool_inputs.tool_use.advance", "Advance", FT_BOOLEAN, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.ask", "claude.wire_tool_inputs.tool_use.ask", "Ask", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.blocked", "claude.wire_tool_inputs.tool_use.blocked", "Blocked", FT_BOOLEAN, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.command", "claude.wire_tool_inputs.tool_use.command", "Command", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.content", "claude.wire_tool_inputs.tool_use.content", "Content", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.cwd", "claude.wire_tool_inputs.tool_use.cwd", "CWD", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.delaySeconds", "claude.wire_tool_inputs.tool_use.delay_seconds", "Delay seconds", FT_INT64, BASE_DEC | BASE_UNIT_STRING, UNS(&units_seconds) },
    { "wireToolInputs.toolu_*.description", "claude.wire_tool_inputs.tool_use.description", "Description", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.done", "claude.wire_tool_inputs.tool_use.done", "Done", FT_INT64, BASE_DEC, NULL },
    { "wireToolInputs.toolu_*.file_path", "claude.wire_tool_inputs.tool_use.file_path", "File path", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.intro", "claude.wire_tool_inputs.tool_use.intro", "Intro", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.items.content", "claude.wire_tool_inputs.tool_use.items.content", "Content", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.items.status", "claude.wire_tool_inputs.tool_use.items.status", "Status", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.limit", "claude.wire_tool_inputs.tool_use.limit", "Limit", FT_INT64, BASE_DEC, NULL },
    { "wireToolInputs.toolu_*.lines", "claude.wire_tool_inputs.tool_use.lines", "Lines", FT_INT64, BASE_DEC, NULL },
    { "wireToolInputs.toolu_*.max_results", "claude.wire_tool_inputs.tool_use.max_results", "Max results", FT_INT64, BASE_DEC, NULL },
    { "wireToolInputs.toolu_*.new_string", "claude.wire_tool_inputs.tool_use.new_string", "New string", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.noop", "claude.wire_tool_inputs.tool_use.noop", "Noop", FT_BOOLEAN, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.offset", "claude.wire_tool_inputs.tool_use.offset", "Offset", FT_INT64, BASE_DEC, NULL },
    { "wireToolInputs.toolu_*.old_string", "claude.wire_tool_inputs.tool_use.old_string", "Old string", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.prompt", "claude.wire_tool_inputs.tool_use.prompt", "Prompt", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.query", "claude.wire_tool_inputs.tool_use.query", "Query", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.questions.header", "claude.wire_tool_inputs.tool_use.questions.header", "Header", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.questions.multiSelect", "claude.wire_tool_inputs.tool_use.questions.multi_select", "Multi select", FT_BOOLEAN, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.questions.options.description", "claude.wire_tool_inputs.tool_use.questions.options.description", "Description", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.questions.options.label", "claude.wire_tool_inputs.tool_use.questions.options.label", "Label", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.questions.question", "claude.wire_tool_inputs.tool_use.questions.question", "Question", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.reason", "claude.wire_tool_inputs.tool_use.reason", "Reason", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.recap", "claude.wire_tool_inputs.tool_use.recap", "Recap", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.replace_all", "claude.wire_tool_inputs.tool_use.replace_all", "Replace all", FT_BOOLEAN, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.run_in_background", "claude.wire_tool_inputs.tool_use.run_in_background", "Run in background", FT_BOOLEAN, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.scope", "claude.wire_tool_inputs.tool_use.scope", "Scope", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.start", "claude.wire_tool_inputs.tool_use.start", "Start", FT_INT64, BASE_DEC, NULL },
    { "wireToolInputs.toolu_*.subagent_type", "claude.wire_tool_inputs.tool_use.subagent_type", "Subagent type", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.tab_id", "claude.wire_tool_inputs.tool_use.tab_id", "Tab ID", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.timeout", "claude.wire_tool_inputs.tool_use.timeout", "Timeout", FT_INT64, BASE_DEC, NULL },
    { "wireToolInputs.toolu_*.title", "claude.wire_tool_inputs.tool_use.title", "Title", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.url", "claude.wire_tool_inputs.tool_use.url", "URL", FT_STRING, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.wait_for_output_ms", "claude.wire_tool_inputs.tool_use.wait_for_output_ms", "Wait for output ms", FT_INT64, BASE_DEC | BASE_UNIT_STRING, UNS(&units_milliseconds) },
};

/* Objects and arrays */
static const claude_field_def_t claude_group_field_defs[] = {
    { "attachment", "claude.attachment", "Attachment", FT_NONE, BASE_NONE, NULL },
    { "attachment.builtInPluginTypes", "claude.attachment.built_in_plugin_types", "Built in plugin types", FT_NONE, BASE_NONE, NULL },
    { "attachment.changes", "claude.attachment.changes", "Changes", FT_NONE, BASE_NONE, NULL },
    { "attachment.context", "claude.attachment.context", "Context", FT_NONE, BASE_NONE, NULL },
    { "attachment.entries", "claude.attachment.entries", "Entries", FT_NONE, BASE_NONE, NULL },
    { "attachment.failedMcpServers", "claude.attachment.failed_mcp_servers", "Failed MCP servers", FT_NONE, BASE_NONE, NULL },
    { "attachment.files", "claude.attachment.files", "Files", FT_NONE, BASE_NONE, NULL },
    { "attachment.identity", "claude.attachment.identity", "Identity", FT_NONE, BASE_NONE, NULL },
    { "attachment.needsAuthMcpServers", "claude.attachment.needs_auth_mcp_servers", "Needs auth MCP servers", FT_NONE, BASE_NONE, NULL },
    { "attachment.origin", "claude.attachment.origin", "Origin", FT_NONE, BASE_NONE, NULL },
    { "attachment.pendingMcpServers", "claude.attachment.pending_mcp_servers", "Pending MCP servers", FT_NONE, BASE_NONE, NULL },
    { "attachment.readdedNames", "claude.attachment.readded_names", "Readded names", FT_NONE, BASE_NONE, NULL },
    { "attachment.removedNames", "claude.attachment.removed_names", "Removed names", FT_NONE, BASE_NONE, NULL },
    { "attachment.removedTypes", "claude.attachment.removed_types", "Removed types", FT_NONE, BASE_NONE, NULL },
    { "attachment.rereadEntry", "claude.attachment.reread_entry", "Reread entry", FT_NONE, BASE_NONE, NULL },
    { "attachment.snapshot", "claude.attachment.snapshot", "Snapshot", FT_NONE, BASE_NONE, NULL },
    { "attachment.toolInputCopies", "claude.attachment.tool_input_copies", "Tool input copies", FT_NONE, BASE_NONE, NULL },
    { "attachment.tools", "claude.attachment.tools", "Tools", FT_NONE, BASE_NONE, NULL },
    { "attachment.tools.schema", "claude.attachment.tools.schema", "Schema", FT_NONE, BASE_NONE, NULL },
    { "attachment.wireHiddenNames", "claude.attachment.wire_hidden_names", "Wire hidden names", FT_NONE, BASE_NONE, NULL },
    { "backup", "claude.backup", "Backup", FT_NONE, BASE_NONE, NULL },
    { "bashEditDiff", "claude.bash_edit_diff", "Bash edit diff", FT_NONE, BASE_NONE, NULL },
    { "bashEditDiff.changedLines", "claude.bash_edit_diff.changed_lines", "Changed lines", FT_NONE, BASE_NONE, NULL },
    { "bashEditDiff.files", "claude.bash_edit_diff.files", "Files", FT_NONE, BASE_NONE, NULL },
    { "bashEditDiff.files.hunks", "claude.bash_edit_diff.files.hunks", "Hunks", FT_NONE, BASE_NONE, NULL },
    { "cacheControl", "claude.cache_control", "Cache control", FT_NONE, BASE_NONE, NULL },
    { "cacheControl.value", "claude.cache_control.value", "Value", FT_NONE, BASE_NONE, NULL },
    { "commandRun", "claude.command_run", "Command run", FT_NONE, BASE_NONE, NULL },
    { "compactMetadata", "claude.compact_metadata", "Compact metadata", FT_NONE, BASE_NONE, NULL },
    { "failedHookErrorIndexes", "claude.failed_hook_error_indexes", "Failed hook error indexes", FT_NONE, BASE_NONE, NULL },
    { "hookAdditionalContext", "claude.hook_additional_context", "Hook additional context", FT_NONE, BASE_NONE, NULL },
    { "hookErrors", "claude.hook_errors", "Hook errors", FT_NONE, BASE_NONE, NULL },
    { "hookInfos", "claude.hook_infos", "Hook infos", FT_NONE, BASE_NONE, NULL },
    { "input", "claude.input", "Input", FT_NONE, BASE_NONE, NULL },
    { "mcpMeta", "claude.mcp_meta", "MCP meta", FT_NONE, BASE_NONE, NULL },
    { "mcpMeta._meta", "claude.mcp_meta.meta", "Meta", FT_NONE, BASE_NONE, NULL },
    { "message", "claude.message", "Message", FT_NONE, BASE_NONE, NULL },
    { "message.content", "claude.message.content.container", "Content", FT_NONE, BASE_NONE, NULL },
    { "message.content.caller", "claude.message.content.caller", "Caller", FT_NONE, BASE_NONE, NULL },
    { "message.content.content", "claude.message.content.content.container", "Content", FT_NONE, BASE_NONE, NULL },
    { "message.content.content.source", "claude.message.content.content.source", "Source", FT_NONE, BASE_NONE, NULL },
    { "message.content.input", "claude.message.content.input", "Input", FT_NONE, BASE_NONE, NULL },
    { "message.content.input.__unparsedToolInput", "claude.message.content.input.unparsed_tool_input", "Unparsed tool input", FT_NONE, BASE_NONE, NULL },
    { "message.content.input.actions", "claude.message.content.input.actions", "Actions", FT_NONE, BASE_NONE, NULL },
    { "message.content.input.items", "claude.message.content.input.items", "Items", FT_NONE, BASE_NONE, NULL },
    { "message.content.input.questions", "claude.message.content.input.questions", "Questions", FT_NONE, BASE_NONE, NULL },
    { "message.content.input.questions.options", "claude.message.content.input.questions.options", "Options", FT_NONE, BASE_NONE, NULL },
    { "message.content.tool", "claude.message.content.tool", "Tool", FT_NONE, BASE_NONE, NULL },
    { "message.diagnostics", "claude.message.diagnostics", "Diagnostics", FT_NONE, BASE_NONE, NULL },
    { "message.diagnostics.cache_miss_reason", "claude.message.diagnostics.cache_miss_reason", "Cache miss reason", FT_NONE, BASE_NONE, NULL },
    { "message.input_transformations", "claude.message.input_transformations", "Input transformations", FT_NONE, BASE_NONE, NULL },
    { "message.output_config", "claude.message.output_config", "Output config", FT_NONE, BASE_NONE, NULL },
    { "message.usage", "claude.message.usage", "Usage", FT_INT64, BASE_DEC, NULL },
    { "message.usage.cache_creation", "claude.message.usage.cache_creation", "Cache creation", FT_NONE, BASE_NONE, NULL },
    { "message.usage.iterations", "claude.message.usage.iterations", "Iterations", FT_NONE, BASE_NONE, NULL },
    { "message.usage.iterations.cache_creation", "claude.message.usage.iterations.cache_creation", "Cache creation", FT_NONE, BASE_NONE, NULL },
    { "message.usage.output_tokens_details", "claude.message.usage.output_tokens_details", "Output tokens details", FT_NONE, BASE_NONE, NULL },
    { "message.usage.server_tool_use", "claude.message.usage.server_tool_use", "Server tool use", FT_NONE, BASE_NONE, NULL },
    { "modelUsage", "claude.model_usage", "Model usage", FT_NONE, BASE_NONE, NULL },
    { "modelUsage.*", "claude.model_usage.model", "Model", FT_NONE, BASE_NONE, NULL },
    { "origin", "claude.origin", "Origin", FT_NONE, BASE_NONE, NULL },
    { "params", "claude.params", "Params", FT_NONE, BASE_NONE, NULL },
    { "params.context_management", "claude.params.context_management", "Context management", FT_NONE, BASE_NONE, NULL },
    { "params.context_management.edits", "claude.params.context_management.edits", "Edits", FT_NONE, BASE_NONE, NULL },
    { "params.output_config", "claude.params.output_config", "Output config", FT_NONE, BASE_NONE, NULL },
    { "params.thinking", "claude.params.thinking", "Thinking", FT_NONE, BASE_NONE, NULL },
    { "permissionDecision", "claude.permission_decision", "Permission decision", FT_NONE, BASE_NONE, NULL },
    { "records", "claude.records", "Records", FT_NONE, BASE_NONE, NULL },
    { "records.server", "claude.records.server", "Server", FT_NONE, BASE_NONE, NULL },
    { "rendered", "claude.rendered", "Rendered", FT_NONE, BASE_NONE, NULL },
    { "renderedInHumanTurn", "claude.rendered_in_human_turn", "Rendered in human turn", FT_NONE, BASE_NONE, NULL },
    { "serverClassifierContext", "claude.server_classifier_context", "Server classifier context", FT_NONE, BASE_NONE, NULL },
    { "serverClassifierContext.context", "claude.server_classifier_context.context", "Context", FT_NONE, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state", "claude.server_classifier_context.context.git_state", "Git state", FT_NONE, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.status", "claude.server_classifier_context.context.git_state.status", "Status", FT_NONE, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.status.counts", "claude.server_classifier_context.context.git_state.status.counts", "Counts", FT_NONE, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.visibility", "claude.server_classifier_context.context.git_state.visibility", "Visibility", FT_NONE, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.visibility.origin", "claude.server_classifier_context.context.git_state.visibility.origin", "Origin", FT_NONE, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.visibility.remotes", "claude.server_classifier_context.context.git_state.visibility.remotes", "Remotes", FT_NONE, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.visibility.visibility_cache", "claude.server_classifier_context.context.git_state.visibility.visibility_cache", "Visibility cache", FT_NONE, BASE_NONE, NULL },
    { "sessions", "claude.sessions", "Sessions", FT_NONE, BASE_NONE, NULL },
    { "shape", "claude.shape", "Shape", FT_NONE, BASE_NONE, NULL },
    { "shape.system", "claude.shape.system", "System", FT_NONE, BASE_NONE, NULL },
    { "shape.tools", "claude.shape.tools", "Tools", FT_NONE, BASE_NONE, NULL },
    { "snapshot", "claude.snapshot", "Snapshot", FT_NONE, BASE_NONE, NULL },
    { "snapshot.trackedFileBackups", "claude.snapshot.tracked_file_backups", "Tracked file backups", FT_NONE, BASE_NONE, NULL },
    { "tail", "claude.tail.container", "Tail", FT_NONE, BASE_NONE, NULL },
    { "thread", "claude.thread", "Thread", FT_NONE, BASE_NONE, NULL },
    { "toolResultFileRefusal", "claude.tool_result_file_refusal", "Tool result file refusal", FT_NONE, BASE_NONE, NULL },
    { "toolUseResult", "claude.tool_use_result.container", "Tool use result", FT_NONE, BASE_NONE, NULL },
    { "toolUseResult.file", "claude.tool_use_result.file", "File", FT_NONE, BASE_NONE, NULL },
    { "toolUseResult.file.dimensions", "claude.tool_use_result.file.dimensions", "Dimensions", FT_NONE, BASE_NONE, NULL },
    { "toolUseResult.gitOperation", "claude.tool_use_result.git_operation", "Git operation", FT_NONE, BASE_NONE, NULL },
    { "toolUseResult.gitOperation.commit", "claude.tool_use_result.git_operation.commit", "Commit", FT_NONE, BASE_NONE, NULL },
    { "toolUseResult.questions", "claude.tool_use_result.questions", "Questions", FT_NONE, BASE_NONE, NULL },
    { "toolUseResult.questions.options", "claude.tool_use_result.questions.options", "Options", FT_NONE, BASE_NONE, NULL },
    { "toolUseResult.results", "claude.tool_use_result.results.container", "Results", FT_NONE, BASE_NONE, NULL },
    { "toolUseResult.results.content", "claude.tool_use_result.results.content", "Content", FT_NONE, BASE_NONE, NULL },
    { "toolUseResult.structuredPatch", "claude.tool_use_result.structured_patch", "Structured patch", FT_NONE, BASE_NONE, NULL },
    { "turnPosition", "claude.turn_position", "Turn position", FT_NONE, BASE_NONE, NULL },
    { "wireIngestContext", "claude.wire_ingest_context", "Wire ingest context", FT_NONE, BASE_NONE, NULL },
    { "wireToolInputs", "claude.wire_tool_inputs", "Wire tool inputs", FT_NONE, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.actions", "claude.wire_tool_inputs.tool_use.actions", "Actions", FT_NONE, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.items", "claude.wire_tool_inputs.tool_use.items", "Items", FT_NONE, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.questions", "claude.wire_tool_inputs.tool_use.questions", "Questions", FT_NONE, BASE_NONE, NULL },
    { "wireToolInputs.toolu_*.questions.options", "claude.wire_tool_inputs.tool_use.questions.options", "Options", FT_NONE, BASE_NONE, NULL },
};

/* Values that are null */
static const claude_field_def_t claude_null_field_defs[] = {
    { "attachment.url", "claude.attachment.url", "URL", FT_NONE, BASE_NONE, NULL },
    { "backup.backupFileName", "claude.backup.backup_file_name.null", "Backup file name", FT_NONE, BASE_NONE, NULL },
    { "message.container", "claude.message.container", "Container", FT_NONE, BASE_NONE, NULL },
    { "message.context_management", "claude.message.context_management", "Context management", FT_NONE, BASE_NONE, NULL },
    { "message.stop_details", "claude.message.stop_details", "Stop details", FT_NONE, BASE_NONE, NULL },
    { "message.stop_reason", "claude.message.stop_reason.null", "Stop reason", FT_NONE, BASE_NONE, NULL },
    { "message.stop_sequence", "claude.message.stop_sequence.null", "Stop sequence", FT_NONE, BASE_NONE, NULL },
    { "message.usage.fallback_credit", "claude.message.usage.fallback_credit", "Fallback credit", FT_NONE, BASE_NONE, NULL },
    { "message.usage.inference_geo", "claude.message.usage.inference_geo.null", "Inference geo", FT_NONE, BASE_NONE, NULL },
    { "message.usage.service_tier", "claude.message.usage.service_tier.null", "Service tier", FT_NONE, BASE_NONE, NULL },
    { "message.usage.speed", "claude.message.usage.speed.null", "Speed", FT_NONE, BASE_NONE, NULL },
    { "parentUuid", "claude.parent_uuid.null", "Parent UUID", FT_NONE, BASE_NONE, NULL },
    { "perTurnEffort", "claude.per_turn_effort.null", "Per turn effort", FT_NONE, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.branch", "claude.server_classifier_context.context.git_state.branch.null", "Branch", FT_NONE, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.default_branch", "claude.server_classifier_context.context.git_state.default_branch.null", "Default branch", FT_NONE, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.root", "claude.server_classifier_context.context.git_state.root.null", "Root", FT_NONE, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.status.counts.untracked", "claude.server_classifier_context.context.git_state.status.counts.untracked", "Untracked", FT_NONE, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.status.porcelain", "claude.server_classifier_context.context.git_state.status.porcelain", "Porcelain", FT_NONE, BASE_NONE, NULL },
    { "serverClassifierContext.context.git_state.visibility.push_remote", "claude.server_classifier_context.context.git_state.visibility.push_remote.null", "Push remote", FT_NONE, BASE_NONE, NULL },
    { "toolUseResult.originalFile", "claude.tool_use_result.original_file.null", "Original file", FT_NONE, BASE_NONE, NULL },
};

#define CLAUDE_MAX_TEXT 256 // Arbitrary
#define TOOLU_PREFIX "toolu_"
#define CLAUDE_MAX_ELIDED 80 // Arbitrary, longest text shown from a tool result in the Info column
#define CLAUDE_MAX_LABEL 100 // Arbitrary, longest prompt or action name in the statistics
#define CLAUDE_MAX_INFO 300  // Arbitrary, longest Info column text, in bytes

void proto_register_claude_session(void);
void event_register_claude_session(void);
void proto_reg_handoff_claude_session(void);
void event_reg_handoff_claude_session(void);

static int proto_claude;

static int hf_claude_object;
static int hf_claude_array;
static int hf_claude_other;
static int hf_claude_tool_use;
static int hf_claude_stream;
static int hf_claude_use_frame;
static int hf_claude_result_frame;
static int hf_claude_thinking_seconds;
static int hf_claude_new_tokens;
static int hf_claude_session_tokens;
static int hf_claude_session_time;
static int hf_claude_elapsed;
static int claude_tap;
static int hf_claude_action;
static int hf_claude_event;
static int hf_claude_context_tokens;
static int hf_claude_tokens_left;
static int hf_claude_mcp_server;
static int hf_claude_mcp_tool;
/* Plus a bunch of other dynamically generated fields. */

static int ett_claude;
static int ett_claude_group;
static int ett_claude_tool_use;

static int *scalar_ids;                 /* HF IDs, parallel to claude_scalar_field_defs */
static int *group_ids;                  /* ... to claude_group_field_defs */
static int *null_ids;                   /* ... to claude_null_field_defs */
static wmem_map_t *scalar_by_path;      /* Scalar path -> (index + 1) into claude_scalar_field_defs */
static wmem_map_t *group_by_path;       /* Object and array path -> (index + 1) */
static wmem_map_t *null_by_path;        /* Path of a null value -> (index + 1) */

static expert_field ei_claude_type_mismatch;

/*
 * Relating events to the human prompt that caused them. Every event except a
 * prompt names the event it follows in "parentUuid", so following those links
 * back leads to the prompt. A prompt and everything that follows from it is a
 * conversation, like a TCP stream, numbered by its conversation index. The
 * link from event UUID to prompt is kept per file.
 */
static wmem_map_t *uuid_to_prompt;      /* Event UUID -> Frame number of its prompt */
static wmem_map_t *uuid_to_time;        /* Event UUID -> nstime_t of the event */
static wmem_map_t *tool_names;          /* Tool use ID -> Name of the tool */
static wmem_map_t *tool_labels;         /* Tool use ID -> What the tool use did */
static wmem_map_t *tool_use_frames;     /* Tool use ID -> Frame number of the tool use */
static wmem_map_t *tool_result_frames;  /* Tool use ID -> Frame number of its result */
static wmem_map_t *seen_requests;       /* API request IDs whose tokens were counted */
static wmem_map_t *sessions;            /* Session ID -> claude_session_t */
static wmem_map_t *prompt_labels;       /* Prompt frame -> Name of the prompt in statistics */

/* What the statistics trees get for each event that belongs to a prompt. */
typedef struct {
    uint32_t prompt;            /* Frame number of the prompt, or 0 */
    bool is_prompt;
    const char *prompt_label;   /* Name of the prompt */
    const char *label;          /* Name of the event */
    const char *info;           /* Text for the Info column */
    int64_t tokens;             /* New tokens used by the API request, once per request */
    bool has_tokens;
    int64_t session_tokens;     /* New tokens used in the session so far */
    nstime_t session_time;      /* Time since the oldest event of the session so far */
    bool has_session;
    nstime_t elapsed;           /* Time since the event this one follows */
    int elapsed_ms;
    bool has_elapsed;
} claude_tap_t;

typedef struct {
    nstime_t start;
    int64_t tokens;
    double cost;                /* totalCostUSD of the last cost-state event */
} claude_session_t;

static bool
claude_state_destroy_cb(wmem_allocator_t *allocator _U_, wmem_cb_event_t event _U_, void *user_data _U_)
{
    uuid_to_prompt = NULL;
    uuid_to_time = NULL;
    tool_labels = NULL;
    tool_names = NULL;
    tool_use_frames = NULL;
    tool_result_frames = NULL;
    seen_requests = NULL;
    prompt_labels = NULL;
    sessions = NULL;
    return false;
}

static void
claude_state_init(void)
{
    if (uuid_to_prompt == NULL) {
        uuid_to_prompt = wmem_map_new(wmem_file_scope(), wmem_str_hash, g_str_equal);
        uuid_to_time = wmem_map_new(wmem_file_scope(), wmem_str_hash, g_str_equal);
        tool_labels = wmem_map_new(wmem_file_scope(), wmem_str_hash, g_str_equal);
        tool_names = wmem_map_new(wmem_file_scope(), wmem_str_hash, g_str_equal);
        tool_use_frames = wmem_map_new(wmem_file_scope(), wmem_str_hash, g_str_equal);
        tool_result_frames = wmem_map_new(wmem_file_scope(), wmem_str_hash, g_str_equal);
        seen_requests = wmem_map_new(wmem_file_scope(), wmem_str_hash, g_str_equal);
        prompt_labels = wmem_map_new(wmem_file_scope(), g_direct_hash, g_direct_equal);
        sessions = wmem_map_new(wmem_file_scope(), wmem_str_hash, g_str_equal);
        wmem_register_callback(wmem_file_scope(), claude_state_destroy_cb, NULL);
    }
}

typedef struct {
    tvbuff_t *tvb;
    packet_info *pinfo;
    const char *buf;
    const jsmntok_t *tokens;
    int num_tokens;
    int *top_keys;      /* Key token of each member of the record, to find them without walking values */
    int num_top_keys;
} claude_ctx_t;

/* Index of the token after the subtree starting at idx. */
static int
next_token(const claude_ctx_t *c, int idx)
{
    int pending = 1;

    while (pending > 0 && idx < c->num_tokens) {
        pending += c->tokens[idx].size - 1;
        idx++;
    }
    return idx;
}

/* Token of the first element of the array at idx, or -1 if idx isn't a
 * non-empty array. */
static int
first_element(const claude_ctx_t *c, int idx)
{
    if (idx < 0 || idx + 1 >= c->num_tokens || c->tokens[idx].type != JSMN_ARRAY || c->tokens[idx].size <= 0) {
        return -1;
    }
    return idx + 1;
}

/* Byte range of a token's value. For a string it includes the quotes: the
 * JSON view in the packet bytes pane matches fields to lines by the key and
 * value, so the range has to end at the closing quote. */
static void
token_range(const jsmntok_t *t, int *start, int *len)
{
    if (t->type == JSMN_STRING) {
        *start = t->start - 1;
        *len = t->end - t->start + 2;
    } else {
        *start = t->start;
        *len = t->end - t->start;
    }
}

static char *
token_string(const claude_ctx_t *c, int idx)
{
    const jsmntok_t *t = &c->tokens[idx];
    char *s = wmem_strndup(c->pinfo->pool, c->buf + t->start, t->end - t->start);

    if (t->type == JSMN_STRING) {
        json_decode_string_inplace(s);
        /* Field values and the Info column have to be valid UTF-8. */
        if (!g_utf8_validate(s, -1, NULL)) {
            s = (char *)ws_utf8_make_valid(c->pinfo->pool, (const uint8_t *)s, (ssize_t)strlen(s));
        }
    }
    return s;
}

/* Value token of the top-level key "name" of the object at obj, or -1. */
static int
find_child(const claude_ctx_t *c, int obj, const char *name)
{
    if (obj < 0 || obj >= c->num_tokens || c->tokens[obj].type != JSMN_OBJECT) {
        return -1;
    }
    size_t len = strlen(name);
    if (obj == 0 && c->top_keys != NULL) {
        for (int i = 0; i < c->num_top_keys; i++) {
            const jsmntok_t *k = &c->tokens[c->top_keys[i]];
            if (k->type == JSMN_STRING && (size_t)(k->end - k->start) == len &&
                memcmp(c->buf + k->start, name, len) == 0) {
                return c->top_keys[i] + 1;
            }
        }
        return -1;
    }
    int idx = obj + 1;
    for (int pairs = c->tokens[obj].size; pairs > 0 && idx + 1 < c->num_tokens; pairs--) {
        const jsmntok_t *k = &c->tokens[idx];
        if (k->type == JSMN_STRING && (size_t)(k->end - k->start) == len &&
            memcmp(c->buf + k->start, name, len) == 0) {
            return idx + 1;
        }
        idx = next_token(c, idx);
    }
    return -1;
}

static const char *
find_child_string(const claude_ctx_t *c, int obj, const char *name)
{
    int v = find_child(c, obj, name);
    if (v < 0 || c->tokens[v].type != JSMN_STRING) {
        return NULL;
    }
    return token_string(c, v);
}

/* A name to show for an object key that has no field of its own: a plain
 * camelCase or snake_case word such as "perTurnEffort" or "stop_sequence"
 * becomes "Per turn effort" or "Stop sequence". Anything else, such as a
 * model name, is left alone. */
static const char *
display_name(const claude_ctx_t *c, const char *key)
{
    if (key == NULL) {
        return "";
    }
    for (const char *p = key; *p; p++) {
        if (!g_ascii_isalpha(*p) && *p != '_') {
            return key;
        }
    }
    GString *out = g_string_new(NULL);
    for (const char *p = key; *p; p++) {
        if (*p == '_') {
            g_string_append_c(out, ' ');
        } else if (p != key && g_ascii_isupper(*p)) {
            g_string_append_c(out, ' ');
            g_string_append_c(out, g_ascii_tolower(*p));
        } else {
            g_string_append_c(out, p == key ? g_ascii_toupper(*p) : *p);
        }
    }
    /* Acronyms are in capitals to match the static field names. */
    static const char *const acronyms[] = { "ai", "api", "atis", "cli", "cwd", "id", "mcp", "os", "pr",
        "sha", "ttl", "url", "usd", "uuid" };
    char **words = wmem_strsplit(c->pinfo->pool, out->str, " ", -1);
    for (char **w = words; *w; w++) {
        for (size_t i = 0; i < array_length(acronyms); i++) {
            if (g_ascii_strcasecmp(*w, acronyms[i]) == 0) {
                for (char *ch = *w; *ch; ch++) {
                    *ch = g_ascii_toupper(*ch);
                }
            }
        }
    }
    char *name = wmem_strjoinv(c->pinfo->pool, " ", words);
    g_string_free(out, TRUE);
    return name;
}

static proto_item *
add_generic(const claude_ctx_t *c, proto_tree *tree, int idx, const char *key)
{
    const jsmntok_t *t = &c->tokens[idx];
    char *text = token_string(c, idx);
    bool is_str = (t->type == JSMN_STRING);
    bool trunc = strlen(text) > CLAUDE_MAX_TEXT;
    if (trunc) {
        ws_utf8_truncate(text, CLAUDE_MAX_TEXT);
    }

    int start, len;
    token_range(t, &start, &len);

    return proto_tree_add_none_format(tree, hf_claude_other, c->tvb, start, len,
        "%s%s%s%s%s%s", display_name(c, key), key ? ": " : "", is_str ? "\"" : "",
        text, trunc ? "..." : "", is_str && !trunc ? "\"" : "");
}

/* Add a scalar. Known paths get a typed item if the value fits the type. */
static void
dissect_scalar(const claude_ctx_t *c, proto_tree *tree, int idx, const char *key, const char *path)
{
    const jsmntok_t *t = &c->tokens[idx];
    int start, len;
    token_range(t, &start, &len);
    int def_idx = GPOINTER_TO_INT(wmem_map_lookup(scalar_by_path, path)) - 1;

    if (def_idx < 0 || t->type == JSMN_PRIMITIVE) {
        /* Null has a field of its own, if we've seen it. */
        if (t->type == JSMN_PRIMITIVE && c->buf[t->start] == 'n') {
            int null_def = GPOINTER_TO_INT(wmem_map_lookup(null_by_path, path)) - 1;
            if (null_def >= 0) {
                proto_tree_add_none_format(tree, null_ids[null_def], c->tvb, start, len,
                    "%s: null", display_name(c, key));
                return;
            }
        }
        if (def_idx < 0) {
            add_generic(c, tree, idx, key);
            return;
        }
    }

    int hf = scalar_ids[def_idx];
    char *text = token_string(c, idx);

    switch (claude_scalar_field_defs[def_idx].type) {
    case FT_STRING:
        if (t->type == JSMN_STRING) {
            proto_tree_add_string(tree, hf, c->tvb, start, len, text);
            return;
        }
        break;
    case FT_BOOLEAN:
        if (t->type == JSMN_PRIMITIVE && (text[0] == 't' || text[0] == 'f')) {
            proto_tree_add_boolean(tree, hf, c->tvb, start, len, text[0] == 't');
            return;
        }
        break;
    case FT_INT64:
        if (t->type == JSMN_PRIMITIVE) {
            int64_t v;
            if (ws_strtoi64(text, NULL, &v)) {
                proto_tree_add_int64(tree, hf, c->tvb, start, len, v);
                return;
            }
        }
        break;
    case FT_DOUBLE:
        if (t->type == JSMN_PRIMITIVE && text[0] != 'n' && text[0] != 't' && text[0] != 'f') {
            char *end = NULL;
            double v = g_ascii_strtod(text, &end);
            if (end && end != text && *end == '\0') {
                proto_tree_add_double(tree, hf, c->tvb, start, len, v);
                return;
            }
        }
        break;
    case FT_ABSOLUTE_TIME: {
        /* An ISO 8601 string, or milliseconds since the epoch */
        nstime_t ts;
        int64_t ms;
        if (t->type == JSMN_STRING) {
            const char *end = iso8601_to_nstime(&ts, text, ISO8601_DATETIME);
            if (end != NULL && *end == '\0' && !nstime_is_unset(&ts)) {
                proto_tree_add_time(tree, hf, c->tvb, start, len, &ts);
                return;
            }
        } else if (t->type == JSMN_PRIMITIVE && ws_strtoi64(text, NULL, &ms) && ms >= 0) {
            nstime_set_zero(&ts);
            ts.secs = (time_t)(ms / 1000);
            ts.nsecs = (int)(ms % 1000) * 1000000;
            proto_tree_add_time(tree, hf, c->tvb, start, len, &ts);
            return;
        }
        break;
    }
    default:
        break;
    }
    /* A value that doesn't have the type of the field. The elements of an
     * array share its path, and arrays can mix types, so leave those alone. */
    proto_item *item = add_generic(c, tree, idx, key);
    if (key == NULL || key[0] != '[') {
        expert_add_info(c->pinfo, item, &ei_claude_type_mismatch);
    }
}

static int dissect_value(const claude_ctx_t *c, proto_tree *tree, int idx, const char *key,
    const char *seg, const char *path);

/* Total of the integer members of the object at obj whose names end in
 * "_tokens". Nested objects (e.g. output_tokens_details) are breakdowns of
 * these counts and aren't added again. */
static int64_t
sum_tokens(const claude_ctx_t *c, int obj)
{
    int64_t total = 0;
    int idx = obj + 1;

    for (int pairs = c->tokens[obj].size; pairs > 0 && idx + 1 < c->num_tokens; pairs--) {
        const jsmntok_t *k = &c->tokens[idx];
        const jsmntok_t *v = &c->tokens[idx + 1];
        if (v->type == JSMN_PRIMITIVE && k->end - k->start > 7 &&
            memcmp(c->buf + k->end - 7, "_tokens", 7) == 0) {
            int64_t n;
            if (ws_strtoi64(token_string(c, idx + 1), NULL, &n)) {
                total += n;
            }
        }
        idx = next_token(c, idx);
    }
    return total;
}

/* The tokens of an API request that are new work: its input, the cache it
 * created and its output, but not the context it read back from the cache. A
 * request's usage covers the whole conversation so far, so adding up the
 * total for each request counts the same context again and again. */
static int64_t
sum_new_tokens(const claude_ctx_t *c, int obj)
{
    int64_t total = 0;
    int idx = obj + 1;

    for (int pairs = c->tokens[obj].size; pairs > 0 && idx + 1 < c->num_tokens; pairs--) {
        const jsmntok_t *k = &c->tokens[idx];
        const jsmntok_t *v = &c->tokens[idx + 1];
        if (v->type == JSMN_PRIMITIVE && k->end - k->start > 7 &&
            memcmp(c->buf + k->end - 7, "_tokens", 7) == 0 &&
            !(k->end - k->start == 23 && memcmp(c->buf + k->start, "cache_read_input_tokens", 23) == 0)) {
            int64_t n;
            if (ws_strtoi64(token_string(c, idx + 1), NULL, &n)) {
                total += n;
            }
        }
        idx = next_token(c, idx);
    }
    return total;
}

/* Can we go one level deeper? Each level of the tree costs one level of
 * dissection depth, which increment_dissection_depth() limits. Stop before
 * that raises an error. */
static bool
too_deep(const claude_ctx_t *c)
{
    return c->pinfo->dissection_depth + 1 >= prefs.gui_max_tree_depth;
}

/* Add each member of the object at idx to tree. Returns the next token. */
static int
// NOLINTNEXTLINE(misc-no-recursion) -- Bounded by prefs.gui_max_tree_depth
dissect_members(const claude_ctx_t *c, proto_tree *tree, int idx, const char *path, const char *seg)
{
    const jsmntok_t *obj = &c->tokens[idx];
    int pairs = obj->size;

    idx++;
    for (; pairs > 0 && idx + 1 < c->num_tokens; pairs--) {
        const jsmntok_t *k = &c->tokens[idx];
        int val = idx + 1;
        char *key = token_string(c, idx);
        const char *child_seg = key;
        bool is_tool = false;

        if (g_str_has_prefix(key, TOOLU_PREFIX)) {
            child_seg = TOOLU_PREFIX "*";
            is_tool = true;
        } else if (seg && strcmp(seg, "modelUsage") == 0) {
            child_seg = "*";
        }
        char *child_path = path[0] ? wmem_strdup_printf(c->pinfo->pool, "%s.%s", path, child_seg)
                                   : wmem_strdup(c->pinfo->pool, child_seg);

        if (is_tool) {
            /* Tool use ID, with the contents of its value beneath it. */
            int vstart, vlen;
            token_range(&c->tokens[val], &vstart, &vlen);
            int vend = vstart + vlen;
            int tool_def = GPOINTER_TO_INT(wmem_map_lookup(scalar_by_path, child_path)) - 1;
            proto_item *ti = proto_tree_add_string(tree, tool_def >= 0 ? scalar_ids[tool_def] : hf_claude_tool_use, c->tvb,
                k->start - 1, vend - (k->start - 1), key + strlen(TOOLU_PREFIX));
            proto_tree *sub = proto_item_add_subtree(ti, ett_claude_tool_use);
            if (c->tokens[val].type == JSMN_OBJECT && !too_deep(c)) {
                increment_dissection_depth(c->pinfo);
                idx = dissect_members(c, sub, val, child_path, child_seg);
                decrement_dissection_depth(c->pinfo);
            } else {
                idx = dissect_value(c, sub, val, NULL, child_seg, child_path);
            }
        } else {
            idx = dissect_value(c, tree, val, key, child_seg, child_path);
        }
    }
    return idx;
}

static int
// NOLINTNEXTLINE(misc-no-recursion) -- Bounded by prefs.gui_max_tree_depth
dissect_value(const claude_ctx_t *c, proto_tree *tree, int idx, const char *key,
    const char *seg, const char *path)
{
    const jsmntok_t *t = &c->tokens[idx];

    if (t->type != JSMN_OBJECT && t->type != JSMN_ARRAY) {
        dissect_scalar(c, tree, idx, key, path);
        return idx + 1;
    }

    int next = next_token(c, idx);

    if (too_deep(c)) {
        add_generic(c, tree, idx, key);
        return next;
    }

    /* Known objects and arrays have a field named after their path. */
    int group_def = GPOINTER_TO_INT(wmem_map_lookup(group_by_path, path)) - 1;
    proto_item *ti;
    if (group_def >= 0 && claude_group_field_defs[group_def].type == FT_INT64 && t->type == JSMN_OBJECT) {
        /* An integer group (message.usage): the total of its token counts. */
        ti = proto_tree_add_int64(tree, group_ids[group_def], c->tvb, t->start, t->end - t->start,
            sum_tokens(c, idx));
    } else if (t->type == JSMN_OBJECT) {
        ti = proto_tree_add_none_format(tree, group_def >= 0 ? group_ids[group_def] : hf_claude_object, c->tvb, t->start, t->end - t->start,
            "%s", group_def >= 0 ? claude_group_field_defs[group_def].name : key ? display_name(c, key) : "Object");
    } else {
        ti = proto_tree_add_none_format(tree, group_def >= 0 ? group_ids[group_def] : hf_claude_array, c->tvb, t->start, t->end - t->start,
            "%s: %d item%s", group_def >= 0 ? claude_group_field_defs[group_def].name : key ? display_name(c, key) : "Array",
            t->size, t->size == 1 ? "" : "s");
    }
    proto_tree *sub = proto_item_add_subtree(ti, ett_claude_group);

    increment_dissection_depth(c->pinfo);
    if (t->type == JSMN_OBJECT) {
        dissect_members(c, sub, idx, path, seg);
    } else {
        int elem = idx + 1;
        for (int i = 0; i < t->size && elem < c->num_tokens; i++) {
            /* Array elements share the array's path. */
            elem = dissect_value(c, sub, elem, wmem_strdup_printf(c->pinfo->pool, "[%d]", i),
                seg, path);
        }
    }
    decrement_dissection_depth(c->pinfo);

    return next;
}

/* Is this event a prompt typed by a human? */
static bool
is_human_prompt(const claude_ctx_t *c, const char *type)
{
    if (strcmp(type, "user") != 0) {
        return false;
    }
    int content = find_child(c, find_child(c, 0, "message"), "content");
    if (content < 0 || c->tokens[content].type != JSMN_STRING) {
        return false;
    }
    const char *kind = find_child_string(c, find_child(c, 0, "origin"), "kind");
    return kind != NULL && strcmp(kind, "human") == 0;
}

/* The conversation (prompt and what followed it) that an event belongs to,
 * or NULL. Also records the event so that events that follow it find it. */
static conversation_t *
find_prompt_conversation(const claude_ctx_t *c, bool is_prompt, claude_tap_t *tap)
{
    packet_info *pinfo = c->pinfo;
    uint32_t prompt;

    claude_state_init();

    if (PINFO_FD_VISITED(pinfo)) {
        prompt = GPOINTER_TO_UINT(p_get_proto_data(wmem_file_scope(), pinfo, proto_claude, 0));
    } else {
        if (is_prompt) {
            prompt = pinfo->num;
        } else {
            /* A last-prompt record has no parent but names the leaf of its chain. */
            const char *parent = find_child_string(c, 0, "parentUuid");
            if (parent == NULL) {
                parent = find_child_string(c, 0, "leafUuid");
            }
            prompt = parent ? GPOINTER_TO_UINT(wmem_map_lookup(uuid_to_prompt, parent)) : 0;
        }
        if (prompt != 0) {
            const char *uuid = find_child_string(c, 0, "uuid");
            if (uuid != NULL) {
                char *key = wmem_strdup(wmem_file_scope(), uuid);
                nstime_t *ts = wmem_new(wmem_file_scope(), nstime_t);
                *ts = pinfo->abs_ts;
                wmem_map_insert(uuid_to_prompt, key, GUINT_TO_POINTER(prompt));
                wmem_map_insert(uuid_to_time, key, ts);
            }
            const char *follows = find_child_string(c, 0, "parentUuid");
            const nstime_t *then = follows ? (const nstime_t *)wmem_map_lookup(uuid_to_time, follows) : NULL;
            if (then != NULL) {
                nstime_t delta;
                nstime_delta(&delta, &pinfo->abs_ts, then);
                if (!nstime_is_negative(&delta) && delta.secs < INT_MAX / 1000 - 1) {
                    tap->elapsed = delta;
                    tap->elapsed_ms = (int)(delta.secs * 1000 + delta.nsecs / 1000000);
                    tap->has_elapsed = true;
                }
            }
            tap->prompt = prompt;
            p_add_proto_data(wmem_file_scope(), pinfo, proto_claude, 0, GUINT_TO_POINTER(prompt));
        }
    }

    if (prompt == 0) {
        return NULL;
    }
    /* Conversations found through the packet's conversation elements are
     * the ones the packet list draws, so use those. */
    conversation_set_elements_by_id(pinfo, CONVERSATION_LOG, prompt);
    /* This also extends the conversation to this frame: the packet list
     * draws its span from its first to its last frame. */
    conversation_t *conv = find_conversation_pinfo(pinfo, 0);
    if (conv == NULL) {
        conv = conversation_new_full(pinfo->num, pinfo->conv_elements);
    }
    return conv;
}

/* A short description of what a tool use does: a command, URL, path, ... */
static const char *
tool_action(const claude_ctx_t *c, const char *tool, int block)
{
    static const struct {
        const char *tool;
        const char *key;
    } keys[] = {
        { "Bash", "command" }, // XXX Does Claude always run bash?
        { "WebFetch", "url" },
        { "WebSearch", "query" },
        { "Read", "file_path" },
        { "Edit", "file_path" },
        { "Write", "file_path" },
        { "NotebookEdit", "notebook_path" },
        { "Glob", "pattern" },
        { "Grep", "pattern" },
        { "ToolSearch", "query" },
        { "Agent", "description" },
        { "mcp__ccd_turn__wrap_up", "recap" },
        { "mcp__terminal__run_in_terminal", "command" },
    };
    int input = find_child(c, block, "input");

    if (input < 0 || c->tokens[input].type != JSMN_OBJECT) {
        return NULL;
    }
    for (size_t i = 0; i < array_length(keys); i++) {
        if (strcmp(tool, keys[i].tool) == 0) {
            const char *value = find_child_string(c, input, keys[i].key);
            if (value != NULL) {
                return value;
            }
        }
    }
    if (strcmp(tool, "mcp__ccd_turn__update_plan") == 0) {
        int items = find_child(c, input, "items");
        if (items >= 0 && c->tokens[items].type == JSMN_ARRAY) {
            return wmem_strdup_printf(c->pinfo->pool, "%d step%s", c->tokens[items].size,
                c->tokens[items].size == 1 ? "" : "s");
        }
    }
    if (strcmp(tool, "AskUserQuestion") == 0) {
        int questions = find_child(c, input, "questions");
        if (questions >= 0 && c->tokens[questions].type == JSMN_ARRAY && c->tokens[questions].size > 0) {
            return find_child_string(c, questions + 1, "question");
        }
    }
    /* Anything else: the first string that is an input. */
    int idx = input + 1;
    for (int pairs = c->tokens[input].size; pairs > 0 && idx + 1 < c->num_tokens; pairs--) {
        if (c->tokens[idx + 1].type == JSMN_STRING && c->tokens[idx + 1].end > c->tokens[idx + 1].start) {
            return token_string(c, idx + 1);
        }
        idx = next_token(c, idx);
    }
    return NULL;
}

/* Make text suitable for one line of the Info column. */
static char *
one_line(char *text)
{
    g_strdelimit(text, "\r\n\t", ' ');
    if (strlen(text) > CLAUDE_MAX_TEXT) {
        ws_utf8_truncate(text, CLAUDE_MAX_TEXT);
    }
    return text;
}

/* Cut text to the length of a name in the statistics. */
static char *
truncate_label(const claude_ctx_t *c, char *text, bool top_level)
{
    one_line(text);
    if (strlen(text) > CLAUDE_MAX_LABEL) {
        ws_utf8_truncate(text, CLAUDE_MAX_LABEL);
    }
    if (!top_level) {
        return text;
    }
    /* The statistics treat a slash in the name of a top-level item as a path
     * separator; a double one is a slash. */
    return wmem_strjoinv(c->pinfo->pool, "//", wmem_strsplit(c->pinfo->pool, text, "/", -1));
}

/* Work out what the statistics need to know about an event whose prompt and
 * elapsed time are already in tap. This is done once, when the event is first
 * dissected. */
static void
fill_tap(const claude_ctx_t *c, claude_tap_t *tap, const char *type, const char *detail,
    const char *name, const char *action, bool is_prompt)
{
    packet_info *pinfo = c->pinfo;
    int message = find_child(c, 0, "message");
    int content = find_child(c, message, "content");
    int block = first_element(c, content);
    char *base;

    tap->is_prompt = is_prompt;

    /* One API request can be split over several events that each repeat its
     * usage. Count it once. */
    int usage = find_child(c, message, "usage");
    const char *request = find_child_string(c, 0, "requestId");
    if (usage >= 0 && c->tokens[usage].type == JSMN_OBJECT && request != NULL &&
        wmem_map_lookup(seen_requests, request) == NULL) {
        wmem_map_insert(seen_requests, wmem_strdup(wmem_file_scope(), request), GINT_TO_POINTER(1));
        tap->tokens = sum_new_tokens(c, usage);
        tap->has_tokens = true;
    }

    /* Running totals for the session. */
    const char *session_id = find_child_string(c, 0, "sessionId");
    if (session_id != NULL) {
        claude_session_t *session = (claude_session_t *)wmem_map_lookup(sessions, session_id);
        if (session == NULL) {
            session = wmem_new0(wmem_file_scope(), claude_session_t);
            session->start = pinfo->abs_ts;
            wmem_map_insert(sessions, wmem_strdup(wmem_file_scope(), session_id), session);
        }
        /* A resumed session replays records from earlier, so the first
         * event is not necessarily the oldest. */
        if (nstime_cmp(&pinfo->abs_ts, &session->start) < 0) {
            session->start = pinfo->abs_ts;
        }
        session->tokens += tap->tokens;
        tap->session_tokens = session->tokens;
        nstime_delta(&tap->session_time, &pinfo->abs_ts, &session->start);
        tap->has_session = true;
    }

    if (tap->prompt == 0) {
        return;
    }

    if (is_prompt) {
        char *text = truncate_label(c, wmem_strdup(pinfo->pool, token_string(c, content)), true);
        char *label = wmem_strdup_printf(wmem_file_scope(), "#%u: %s", pinfo->num, text);
        wmem_map_insert(prompt_labels, GUINT_TO_POINTER(pinfo->num), label);
    }
    tap->prompt_label = (const char *)wmem_map_lookup(prompt_labels, GUINT_TO_POINTER(tap->prompt));

    if (name != NULL) {
        base = wmem_strdup_printf(pinfo->pool, "%s%s%s", name, action ? ": " : "",
            action ? action : "");
        const char *id = find_child_string(c, block, "id");
        if (id != NULL) {
            wmem_map_insert(tool_labels, wmem_strdup(wmem_file_scope(), id), wmem_strdup(wmem_file_scope(), base));
            wmem_map_insert(tool_names, wmem_strdup(wmem_file_scope(), id), wmem_strdup(wmem_file_scope(), name));
        }
    } else if (detail != NULL && strcmp(detail, "tool_result") == 0) {
        const char *id = find_child_string(c, block, "tool_use_id");
        const char *used = id ? (const char *)wmem_map_lookup(tool_labels, id) : NULL;
        base = wmem_strdup_printf(pinfo->pool, "%s (result)", used ? used : "tool result");
    } else {
        base = wmem_strdup_printf(pinfo->pool, "%s%s%s", type, detail ? ": " : "", detail ? detail : "");
    }
    tap->label = wmem_strdup_printf(wmem_file_scope(), "#%u %s", pinfo->num, truncate_label(c, base, false));
}

/* The distinct string values of the member "key" of the objects in the array
 * at arr, joined with commas. NULL if there are none. */
static char *
array_member_values(const claude_ctx_t *c, int arr, const char *key)
{
    if (arr < 0 || c->tokens[arr].type != JSMN_ARRAY) {
        return NULL;
    }
    wmem_strbuf_t *buf = wmem_strbuf_new(c->pinfo->pool, "");
    wmem_array_t *seen = wmem_array_new(c->pinfo->pool, sizeof(char *));
    int elem = arr + 1;

    for (int i = 0; i < c->tokens[arr].size && elem < c->num_tokens; i++) {
        const char *value = find_child_string(c, elem, key);
        bool duplicate = false;
        for (unsigned j = 0; value != NULL && j < wmem_array_get_count(seen); j++) {
            if (strcmp(*(char **)wmem_array_index(seen, j), value) == 0) {
                duplicate = true;
            }
        }
        if (value != NULL && !duplicate) {
            wmem_strbuf_append_printf(buf, "%s%s", wmem_strbuf_get_len(buf) ? ", " : "", value);
            wmem_array_append_one(seen, value);
        }
        elem = next_token(c, elem);
    }
    return wmem_strbuf_get_len(buf) ? wmem_strbuf_finalize(buf) : NULL;
}

/* A first part of text, for entries that only hint at a long text. The length
 * is in characters, unlike the byte limits of one_line(). */
static char *
first_chars(const claude_ctx_t *c, const char *text, int chars)
{
    char *line = one_line(g_strstrip(wmem_strdup(c->pinfo->pool, text)));

    if (g_utf8_strlen(line, -1) > chars) {
        *g_utf8_offset_to_pointer(line, chars) = '\0';
        line = wmem_strdup_printf(c->pinfo->pool, "%s...", line);
    }
    return line;
}

/* Text that fits the Info column, with "..." where it was cut. */
static char *
elide(const claude_ctx_t *c, const char *text)
{
    return first_chars(c, text, CLAUDE_MAX_ELIDED);
}

/* The text of the first tool result in a message's content: a string, or the
 * text of the first block of a list. */
static const char *
tool_result_text(const claude_ctx_t *c, int block)
{
    int result = find_child(c, block, "content");

    if (result < 0) {
        return NULL;
    }
    if (c->tokens[result].type == JSMN_STRING) {
        return token_string(c, result);
    }
    if (c->tokens[result].type == JSMN_ARRAY && c->tokens[result].size > 0) {
        return find_child_string(c, result + 1, "text");
    }
    return NULL;
}

/* Total tokens of all models of a cost-state event: what was read, written
 * and generated. Thinking tokens are part of the output and aren't added. */
static int64_t
cost_state_tokens(const claude_ctx_t *c, int usage)
{
    static const char *const names[] = { "inputTokens", "outputTokens", "cacheReadInputTokens",
        "cacheCreationInputTokens" };
    int64_t total = 0;

    if (usage < 0 || c->tokens[usage].type != JSMN_OBJECT) {
        return 0;
    }
    int idx = usage + 1;
    for (int models = c->tokens[usage].size; models > 0 && idx + 1 < c->num_tokens; models--) {
        int model = idx + 1;
        for (size_t i = 0; i < array_length(names); i++) {
            int tok = find_child(c, model, names[i]);
            int64_t n;
            if (tok >= 0 && c->tokens[tok].type == JSMN_PRIMITIVE && ws_strtoi64(token_string(c, tok), NULL, &n)) {
                total += n;
            }
        }
        idx = next_token(c, idx);
    }
    return total;
}

/* The string members of the array at arr, joined with commas, or NULL. */
static char *
join_strings(const claude_ctx_t *c, int arr)
{
    if (arr < 0 || c->tokens[arr].type != JSMN_ARRAY) {
        return NULL;
    }
    wmem_strbuf_t *buf = wmem_strbuf_new(c->pinfo->pool, "");
    int elem = arr + 1;
    for (int i = 0; i < c->tokens[arr].size && elem < c->num_tokens; i++) {
        if (c->tokens[elem].type == JSMN_STRING) {
            wmem_strbuf_append_printf(buf, "%s%s", wmem_strbuf_get_len(buf) ? ", " : "", token_string(c, elem));
        }
        elem = next_token(c, elem);
    }
    return wmem_strbuf_get_len(buf) ? wmem_strbuf_finalize(buf) : NULL;
}

/* The names of the members of the object at obj, joined with commas. If
 * only_true is set, only members that are true. */
static char *
join_keys(const claude_ctx_t *c, int obj, bool only_true)
{
    if (obj < 0 || c->tokens[obj].type != JSMN_OBJECT) {
        return NULL;
    }
    wmem_strbuf_t *buf = wmem_strbuf_new(c->pinfo->pool, "");
    int idx = obj + 1;
    for (int pairs = c->tokens[obj].size; pairs > 0 && idx + 1 < c->num_tokens; pairs--) {
        const jsmntok_t *v = &c->tokens[idx + 1];
        if (!only_true || (v->type == JSMN_PRIMITIVE && c->buf[v->start] == 't')) {
            wmem_strbuf_append_printf(buf, "%s%s", wmem_strbuf_get_len(buf) ? ", " : "", token_string(c, idx));
        }
        idx = next_token(c, idx);
    }
    return wmem_strbuf_get_len(buf) ? wmem_strbuf_finalize(buf) : NULL;
}

/* Number of elements of the array at idx, or 0. */
static int
array_size(const claude_ctx_t *c, int idx)
{
    return (idx >= 0 && c->tokens[idx].type == JSMN_ARRAY) ? c->tokens[idx].size : 0;
}

/* The value of an integer or number member as text, or NULL. */
static const char *
find_child_number(const claude_ctx_t *c, int obj, const char *name)
{
    int v = find_child(c, obj, name);
    return (v >= 0 && c->tokens[v].type == JSMN_PRIMITIVE && c->buf[c->tokens[v].start] != 'n') ?
        token_string(c, v) : NULL;
}

/* Text of a user prompt for the Info column: no leading blanks, and a
 * <pasted_content ...> wrapper is shown as "[pasted]". */
static char *
prompt_text(const claude_ctx_t *c, const char *text)
{
    const char *p = text;

    while (g_ascii_isspace(*p)) {
        p++;
    }
    if (g_str_has_prefix(p, "<pasted_content")) {
        const char *close = strchr(p, '>');
        if (close != NULL) {
            p = close + 1;
            while (g_ascii_isspace(*p)) {
                p++;
            }
            return wmem_strdup_printf(c->pinfo->pool, "[pasted] %s", p);
        }
    }
    return wmem_strdup(c->pinfo->pool, p);
}

/* The text of a user event that is neither a prompt nor a tool result: a
 * string, or the first text block. */
static const char *
user_text(const claude_ctx_t *c, int content, int block)
{
    if (content >= 0 && c->tokens[content].type == JSMN_STRING) {
        return token_string(c, content);
    }
    return find_child_string(c, block, "text");
}

/* Text between <tag> and </tag>, or NULL. */
static char *
tag_text(const claude_ctx_t *c, const char *text, const char *tag)
{
    char *open = wmem_strdup_printf(c->pinfo->pool, "<%s>", tag);
    char *close = wmem_strdup_printf(c->pinfo->pool, "</%s>", tag);
    const char *start = strstr(text, open);
    if (start == NULL) {
        return NULL;
    }
    start += strlen(open);
    const char *end = strstr(start, close);
    return end ? wmem_strndup(c->pinfo->pool, start, (size_t)(end - start)) : NULL;
}

/* The number of tokens left in a total_tokens_reminder attachment:
 * "<total_tokens>15000000 tokens left</total_tokens>" */
static bool
tokens_left(const claude_ctx_t *c, int attachment, uint64_t *left)
{
    const char *text = find_child_string(c, attachment, "text");
    const char *start = text ? strstr(text, "<total_tokens>") : NULL;

    if (start == NULL) {
        return false;
    }
    start += strlen("<total_tokens>");
    size_t digits = strspn(start, "0123456789");
    return digits > 0 && digits < 20 &&
        ws_strtou64(wmem_strndup(c->pinfo->pool, start, digits), NULL, left);
}

/* The tokens in the prompt of an API request: what it read from the cache,
 * wrote to it, and sent as new input. */
static bool
context_tokens(const claude_ctx_t *c, uint64_t *total)
{
    int usage = find_child(c, find_child(c, 0, "message"), "usage");
    static const char *const members[] = { "input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens" };
    bool found = false;

    *total = 0;
    for (size_t i = 0; i < array_length(members); i++) {
        const char *text = find_child_number(c, usage, members[i]);
        uint64_t n;
        if (text != NULL && ws_strtou64(text, NULL, &n)) {
            *total += n;
            found = true;
        }
    }
    return found;
}

/* Split "mcp__<server>__<tool>". The server ends at the first "__" after the
 * prefix, so the tool name can have underscores of its own. */
static bool
mcp_name(const claude_ctx_t *c, const char *name, const char **server, const char **tool)
{
    if (name == NULL || !g_str_has_prefix(name, "mcp__")) {
        return false;
    }
    const char *start = name + strlen("mcp__");
    const char *sep = strstr(start, "__");
    if (sep == NULL || sep == start || sep[2] == '\0') {
        return false;
    }
    *server = wmem_strndup(c->pinfo->pool, start, (size_t)(sep - start));
    *tool = sep + 2;
    return true;
}

/* A summary of an attachment for the Info column, or NULL. */
static char *
attachment_summary(const claude_ctx_t *c, const char *kind)
{
    packet_info *pinfo = c->pinfo;
    int attachment = find_child(c, 0, "attachment");

    if (kind == NULL) {
        return NULL;
    }
    if (strcmp(kind, "environment") == 0) {
        const char *dir = find_child_string(c, find_child(c, attachment, "snapshot"), "workingDirectory");
        return dir ? wmem_strdup(pinfo->pool, dir) : NULL;
    }
    if (strcmp(kind, "total_tokens_reminder") == 0) {
        uint64_t left;
        return tokens_left(c, attachment, &left) ?
            wmem_strdup_printf(pinfo->pool, "%" PRIu64 " tokens left", left) : NULL;
    }
    if (strcmp(kind, "deferred_tools_record") == 0) {
        return wmem_strdup_printf(pinfo->pool, "%d deferred tools", array_size(c, find_child(c, attachment, "entries")));
    }
    if (strcmp(kind, "silent_turn_reminder") == 0) {
        const char *text = find_child_string(c, attachment, "text");
        return text ? elide(c, text) : NULL;
    }
    if (strcmp(kind, "deferred_tools_delta") == 0) {
        return wmem_strdup_printf(pinfo->pool, "+%d / -%d tools",
            array_size(c, find_child(c, attachment, "addedNames")),
            array_size(c, find_child(c, attachment, "removedNames")));
    }
    if (strcmp(kind, "skill_listing") == 0) {
        const char *count = find_child_number(c, attachment, "skillCount");
        return count ? wmem_strdup_printf(pinfo->pool, "%s skills", count) : NULL;
    }
    if (strcmp(kind, "agent_listing_delta") == 0) {
        int added = find_child(c, attachment, "addedTypes");
        char *names = join_strings(c, added);
        return names ? wmem_strdup_printf(pinfo->pool, "+%d agents: %s", array_size(c, added), names) : NULL;
    }
    if (strcmp(kind, "session_context") == 0) {
        /* Only the names: the values can hold personal data. */
        return join_keys(c, find_child(c, attachment, "context"), false);
    }
    if (strcmp(kind, "queued_command") == 0) {
        const char *prompt = find_child_string(c, attachment, "prompt");
        return prompt ? elide(c, prompt) : NULL;
    }
    if (strcmp(kind, "remote_session_change") == 0) {
        const char *url = find_child_string(c, attachment, "url");
        if (url != NULL) {
            return wmem_strdup(pinfo->pool, url);
        }
        char *managed = join_keys(c, attachment, true);
        return managed ? wmem_strdup_printf(pinfo->pool, "true: %s", managed) : NULL;
    }
    if (strcmp(kind, "mcp_instructions_delta") == 0) {
        char *names = join_strings(c, find_child(c, attachment, "addedNames"));
        return names ? wmem_strdup_printf(pinfo->pool, "+%s", names) : NULL;
    }
    if (strcmp(kind, "credential_org") == 0) {
        const char *uuid = find_child_string(c, attachment, "organizationUuid");
        return uuid ? wmem_strdup_printf(pinfo->pool, "%.8s", uuid) : NULL;
    }
    if (strcmp(kind, "compact_file_reference") == 0) {
        const char *path = find_child_string(c, attachment, "displayPath");
        return path ? wmem_strdup(pinfo->pool, path) : NULL;
    }
    if (strcmp(kind, "auto_mode") == 0) {
        return join_keys(c, attachment, true);
    }
    if (strcmp(kind, "edited_text_file") == 0) {
        const char *filename = find_child_string(c, attachment, "filename");
        return filename ? wmem_strdup(pinfo->pool, filename) : NULL;
    }
    if (strcmp(kind, "date") == 0) {
        const char *date = find_child_string(c, attachment, "date");
        return date ? wmem_strdup(pinfo->pool, date) : NULL;
    }
    if (strcmp(kind, "model") == 0) {
        int identity = find_child(c, attachment, "identity");
        const char *name = find_child_string(c, identity, "marketingName");
        const char *cutoff = find_child_string(c, identity, "knowledgeCutoff");
        if (name == NULL) {
            return NULL;
        }
        return cutoff ? wmem_strdup_printf(pinfo->pool, "%s, knowledge cutoff %s", name, cutoff) :
            wmem_strdup(pinfo->pool, name);
    }
    if (strcmp(kind, "instructions") == 0) {
        /* The instructions themselves are very long. List where they come from. */
        return array_member_values(c, find_child(c, attachment, "files"), "type");
    }
    if (strcmp(kind, "prompt_snapshot") == 0) {
        int prompts = find_child(c, attachment, "systemPrompt");
        int first = first_element(c, prompts);
        if (first >= 0 && c->tokens[first].type == JSMN_STRING) {
            return first_chars(c, token_string(c, first), 20);
        }
    }
    return NULL;
}

/* Cut text to fit the Info column, not in the middle of a multibyte character. */
static char *
fit_info(wmem_allocator_t *pool, char *text)
{
    if (!g_utf8_validate(text, -1, NULL)) {
        char *valid = g_utf8_make_valid(text, -1);
        text = wmem_strdup(pool, valid);
        g_free(valid);
    }
    if (strlen(text) > CLAUDE_MAX_INFO) {
        ws_utf8_truncate(text, CLAUDE_MAX_INFO);
    }
    return text;
}

/* The text of the Info column. Built when an event is first dissected: some
 * parts depend on earlier events. */
static char *
build_info(const claude_ctx_t *c, const char *type, const char *detail, const char *name,
    const char *action, int block, bool is_prompt)
{
    wmem_allocator_t *pool = c->pinfo->pool;
    int message = find_child(c, 0, "message");
    int content = find_child(c, message, "content");
    const char *text;

    if (is_prompt) {
        return wmem_strdup_printf(pool, "User prompt: %s", one_line(prompt_text(c, token_string(c, content))));
    }
    if ((text = find_child_string(c, 0, "lastPrompt")) != NULL) {
        return wmem_strdup_printf(pool, "Last prompt: %s", first_chars(c, text, 40));
    }
    if (name != NULL) {
        /* A command is the whole story of a Bash tool use. */
        return wmem_strdup_printf(pool, "Tool use: %s%s%s",
            action != NULL && strcmp(name, "Bash") == 0 ? "" : name,
            action != NULL && strcmp(name, "Bash") != 0 ? ": " : "",
            action ? one_line(wmem_strdup(pool, action)) : "");
    }
    if (strcmp(type, "system") == 0 && detail != NULL) {
        if (strcmp(detail, "stop_hook_summary") == 0) {
            char *hooks = array_member_values(c, find_child(c, 0, "hookInfos"), "command");
            return wmem_strdup_printf(pool, "Stop hook: %s", hooks ? one_line(hooks) : "");
        }
        if (strcmp(detail, "compact_boundary") == 0) {
            int meta = find_child(c, 0, "compactMetadata");
            const char *trigger = find_child_string(c, meta, "trigger");
            const char *pre = find_child_number(c, meta, "preTokens");
            const char *post = find_child_number(c, meta, "postTokens");
            if (trigger && pre && post) {
                return wmem_strdup_printf(pool, "Compact boundary: %s, %s -> %s tokens", trigger, pre, post);
            }
        }
        if (strcmp(detail, "informational") == 0 && (text = find_child_string(c, 0, "content")) != NULL) {
            return wmem_strdup_printf(pool, "System: %s", elide(c, text));
        }
    }
    if (strcmp(type, "assistant") == 0 && detail != NULL) {
        if (strcmp(detail, "thinking") == 0) {
            /* The tokens are the block's own count, or else those of the response. */
            int tokens = find_child(c, block, "thinking_tokens");
            if (tokens < 0) {
                tokens = find_child(c, find_child(c, message, "usage"), "output_tokens");
            }
            const char *ms = find_child_number(c, 0, "thinkingDurationMs");
            wmem_strbuf_t *info = wmem_strbuf_new(pool, "Assistant: thinking");
            if (tokens >= 0 && c->tokens[tokens].type == JSMN_PRIMITIVE) {
                wmem_strbuf_append_printf(info, ", %s tokens", token_string(c, tokens));
            }
            if (ms != NULL) {
                wmem_strbuf_append_printf(info, ", %.1fs", g_ascii_strtod(ms, NULL) / 1000.0);
            }
            return wmem_strbuf_finalize(info);
        }
        if (strcmp(detail, "text") == 0) {
            text = find_child_string(c, block, "text");
            return wmem_strdup_printf(pool, "Assistant: %s", text ? one_line(wmem_strdup(pool, text)) : "");
        }
    }
    if (strcmp(type, "custom-title") == 0 && (text = find_child_string(c, 0, "customTitle")) != NULL) {
        return wmem_strdup_printf(pool, "Custom title: %s", one_line(wmem_strdup(pool, text)));
    }
    if (strcmp(type, "agent-name") == 0 && (text = find_child_string(c, 0, "agentName")) != NULL) {
        return wmem_strdup_printf(pool, "Agent name: %s", one_line(wmem_strdup(pool, text)));
    }
    if (strcmp(type, "ai-title") == 0 && (text = find_child_string(c, 0, "aiTitle")) != NULL) {
        return wmem_strdup_printf(pool, "AI title: %s", one_line(wmem_strdup(pool, text)));
    }
    if (strcmp(type, "cost-state") == 0) {
        const char *total = find_child_number(c, 0, "totalCostUSD");
        double cost = total ? g_ascii_strtod(total, NULL) : 0.0;
        const char *session_id = find_child_string(c, 0, "sessionId");
        claude_session_t *session = session_id ? (claude_session_t *)wmem_map_lookup(sessions, session_id) : NULL;
        double change = session ? cost - session->cost : cost;
        if (session != NULL && !PINFO_FD_VISITED(c->pinfo)) {
            session->cost = cost;
        }
        return wmem_strdup_printf(pool, cost < 0.01 ? "Cost state: $%.4f (%+.4f), %" PRId64 " tokens" :
            "Cost state: $%.2f (%+.2f), %" PRId64 " tokens", cost, change,
            cost_state_tokens(c, find_child(c, 0, "modelUsage")));
    }
    if (strcmp(type, "queue-operation") == 0 && (text = find_child_string(c, 0, "operation")) != NULL) {
        const char *queued = find_child_string(c, 0, "content");
        return queued ? wmem_strdup_printf(pool, "Queue operation: %s: %s", text, elide(c, queued)) :
            wmem_strdup_printf(pool, "Queue operation: %s", text);
    }
    if (strcmp(type, "file-history-snapshot") == 0) {
        int snapshot = find_child(c, 0, "snapshot");
        int tracked = find_child(c, snapshot, "trackedFileBackups");
        const char *stamp = find_child_string(c, snapshot, "timestamp");
        if (stamp != NULL) {
            return (tracked >= 0 && c->tokens[tracked].type == JSMN_OBJECT) ?
                wmem_strdup_printf(pool, "File history snapshot: %d file%s, %s", c->tokens[tracked].size,
                    c->tokens[tracked].size == 1 ? "" : "s", stamp) :
                wmem_strdup_printf(pool, "File history snapshot: %s", stamp);
        }
    }
    if (strcmp(type, "file-history-delta") == 0) {
        const char *path = find_child_string(c, 0, "trackingPath");
        const char *version = find_child_number(c, find_child(c, 0, "backup"), "version");
        if (path != NULL) {
            return wmem_strdup_printf(pool, "File history delta: %s%s%s", path, version ? " v" : "",
                version ? version : "");
        }
    }
    if (strcmp(type, "api-request") == 0) {
        const char *model = find_child_string(c, find_child(c, 0, "params"), "model");
        const char *source = find_child_string(c, 0, "querySource");
        if (model != NULL) {
            return wmem_strdup_printf(pool, "API request: %s%s%s%s", model, source ? " (" : "",
                source ? source : "", source ? ")" : "");
        }
    }
    if (strcmp(type, "api-request-route") == 0) {
        const char *provider = find_child_string(c, 0, "provider");
        const char *credential = find_child_string(c, 0, "credential");
        if (provider != NULL) {
            return wmem_strdup_printf(pool, "API request route: %s%s%s%s", provider, credential ? " (" : "",
                credential ? credential : "", credential ? ")" : "");
        }
    }
    if (strcmp(type, "api-request-shape") == 0) {
        const char *version = find_child_string(c, 0, "version");
        const char *hash = find_child_string(c, 0, "shapeHash");
        if (hash != NULL) {
            return wmem_strdup_printf(pool, "API request shape: %s%s%.8s", version ? version : "",
                version ? ", " : "", hash);
        }
    }
    if (strcmp(type, "api-request-blob") == 0) {
        int blob = find_child(c, 0, "message");
        const char *role = find_child_string(c, blob, "role");
        int blob_content = find_child(c, blob, "content");
        const char *blob_text = NULL;
        if (blob_content >= 0 && c->tokens[blob_content].type == JSMN_STRING) {
            blob_text = token_string(c, blob_content);
        } else if (first_element(c, blob_content) >= 0) {
            blob_text = find_child_string(c, first_element(c, blob_content), "text");
        }
        return wmem_strdup_printf(pool, "API request blob: %s%s%s", role ? role : "",
            blob_text ? ", " : "", blob_text ? first_chars(c, blob_text, 40) : "");
    }
    if (strcmp(type, "atis-latch") == 0) {
        text = find_child_string(c, 0, "atis");
        return (text && *text) ? wmem_strdup_printf(pool, "ATIS latch: %s", elide(c, text)) :
            wmem_strdup(pool, "ATIS latch");
    }
    if (strcmp(type, "mode") == 0 && (text = find_child_string(c, 0, "mode")) != NULL) {
        return wmem_strdup_printf(pool, "Mode: %s", text);
    }
    if (strcmp(type, "relocated") == 0 && (text = find_child_string(c, 0, "relocatedCwd")) != NULL) {
        return wmem_strdup_printf(pool, "Relocated: %s", text);
    }
    if (strcmp(type, "data-flow-records") == 0) {
        int records = find_child(c, 0, "records");
        char *tools = array_member_values(c, records, "tool_name");
        if (tools != NULL) {
            return wmem_strdup_printf(pool, "Data flow: %s", one_line(tools));
        }
        return records >= 0 && c->tokens[records].type == JSMN_ARRAY ?
            wmem_strdup_printf(pool, "Data flow: %d record%s", c->tokens[records].size,
                c->tokens[records].size == 1 ? "" : "s") : wmem_strdup(pool, "Data flow");
    }
    if (strcmp(type, "call-started") == 0 && (text = find_child_string(c, 0, "name")) != NULL) {
        int input = find_child(c, 0, "input");
        const char *what = find_child_string(c, input, "command");
        if (what == NULL) {
            what = find_child_string(c, input, "description");
        }
        return wmem_strdup_printf(pool, "Call started: %s%s%s", text, what ? ": " : "",
            what ? one_line(wmem_strdup(pool, what)) : "");
    }
    if (strcmp(type, "derived-from") == 0) {
        int parents = find_child(c, 0, "sessions");
        int first = first_element(c, parents);
        const char *via = find_child_string(c, first, "via");
        const char *id = find_child_string(c, first, "id");
        if (id != NULL) {
            return wmem_strdup_printf(pool, "Derived from: %s of %.8s", via ? via : "session", id);
        }
    }
    if (strcmp(type, "tools-used") == 0) {
        char *tools = join_strings(c, find_child(c, 0, "tools"));
        return wmem_strdup_printf(pool, "Tools used: %s", tools ? tools : "");
    }
    if (strcmp(type, "user") == 0) {
        const char *origin = find_child_string(c, find_child(c, 0, "origin"), "kind");
        if (detail != NULL && strcmp(detail, "tool_result") == 0) {
            const char *id = find_child_string(c, block, "tool_use_id");
            const char *tool = id ? (const char *)wmem_map_lookup(tool_names, id) : NULL;
            int error = find_child(c, block, "is_error");
            bool is_error = error >= 0 && c->buf[c->tokens[error].start] == 't';
            text = tool_result_text(c, block);
            return wmem_strdup_printf(pool, "Tool %s%s%s%s%s%s", is_error ? "error" : "result",
                tool ? " (" : "", tool ? tool : "", tool ? ")" : "",
                text ? ": " : "", text ? elide(c, text) : "");
        }
        text = user_text(c, content, block);
        if (text != NULL) {
            if (origin != NULL && strcmp(origin, "task-notification") == 0) {
                char *summary = tag_text(c, text, "summary");
                return wmem_strdup_printf(pool, "Task notification: %s", elide(c, summary ? summary : text));
            }
            if (g_str_has_prefix(text, "[Request interrupted")) {
                return wmem_strdup(pool, "Interrupted");
            }
            return wmem_strdup_printf(pool, "User: %s", elide(c, text));
        }
    }

    char *summary = strcmp(type, "attachment") == 0 ? attachment_summary(c, detail) : NULL;
    /* Capitalize the type, like the other entries. */
    char *title = wmem_strdup(pool, type);
    char *dash = strchr(title, '-');
    if (dash != NULL && (dash - title == 3 && g_str_has_prefix(title, "api"))) {
        memcpy(title, "API", 3);
    } else if (dash != NULL && (dash - title == 4 && g_str_has_prefix(title, "atis"))) {
        memcpy(title, "ATIS", 4);
    } else {
        title[0] = g_ascii_toupper(title[0]);
    }
    return wmem_strdup_printf(pool, "%s%s%s%s%s", title, detail ? ": " : "", detail ? detail : "",
        summary ? ": " : "", summary ? summary : "");
}

/* Show the frame of the result of each tool use in a message, and the frame of
 * the tool use of each result, so that the packet list connects them. The
 * result of a tool use is not known until the first pass has reached it. */
static void
relate_tools(const claude_ctx_t *c, proto_tree *tree, bool first_pass)
{
    packet_info *pinfo = c->pinfo;
    const char *type = find_child_string(c, 0, "type");
    int content = find_child(c, find_child(c, 0, "message"), "content");

    /* Not api-request-blob records: they repeat blocks of earlier messages. */
    if (type == NULL || (strcmp(type, "assistant") != 0 && strcmp(type, "user") != 0) ||
        content < 0 || c->tokens[content].type != JSMN_ARRAY) {
        return;
    }
    int elem = content + 1;
    for (int i = 0; i < c->tokens[content].size && elem < c->num_tokens; i++, elem = next_token(c, elem)) {
        const char *block_type = find_child_string(c, elem, "type");
        if (block_type == NULL) {
            continue;
        }
        if (strcmp(block_type, "tool_use") == 0) {
            const char *id = find_child_string(c, elem, "id");
            if (id == NULL) {
                continue;
            }
            if (first_pass && wmem_map_lookup(tool_use_frames, id) == NULL) {
                wmem_map_insert(tool_use_frames, wmem_strdup(wmem_file_scope(), id), GUINT_TO_POINTER(pinfo->num));
            }
            unsigned result = GPOINTER_TO_UINT(wmem_map_lookup(tool_result_frames, id));
            if (result != 0) {
                proto_item_set_generated(proto_tree_add_uint(tree, hf_claude_result_frame, c->tvb, 0, 0, result));
            }
        } else if (strcmp(block_type, "tool_result") == 0) {
            const char *id = find_child_string(c, elem, "tool_use_id");
            if (id == NULL) {
                continue;
            }
            if (first_pass && wmem_map_lookup(tool_result_frames, id) == NULL) {
                wmem_map_insert(tool_result_frames, wmem_strdup(wmem_file_scope(), id), GUINT_TO_POINTER(pinfo->num));
            }
            unsigned use = GPOINTER_TO_UINT(wmem_map_lookup(tool_use_frames, id));
            if (use != 0) {
                proto_item_set_generated(proto_tree_add_uint(tree, hf_claude_use_frame, c->tvb, 0, 0, use));
            }
        }
    }
}

/* A short label for what a record is. Unlike the Info column it has no
 * details, so it can be used to filter, sort and color. */
static const char *
event_label(const claude_ctx_t *c, const char *type, const char *detail, const char *name,
    int block, bool is_prompt)
{
    wmem_allocator_t *pool = c->pinfo->pool;
    static const struct { const char *type; const char *label; } simple[] = {
        { "last-prompt", "Last prompt" }, { "custom-title", "Title" }, { "agent-name", "Title" },
        { "ai-title", "Title" }, { "cost-state", "Cost" }, { "file-history-snapshot", "File history" },
        { "file-history-delta", "File history" }, { "api-request", "API request" },
        { "api-request-route", "API route" }, { "api-request-shape", "API shape" },
        { "api-request-blob", "API blob" }, { "tools-used", "Tools used" }, { "mode", "Mode" },
        { "atis-latch", "ATIS" }, { "relocated", "Relocated" }, { "data-flow-records", "Data flow" },
        { "call-started", "Call started" }, { "derived-from", "Derived from" },
    };
    const char *text;

    if (is_prompt) {
        return "Prompt";
    }
    if (name != NULL) {
        return g_str_has_prefix(name, "mcp__") ? "MCP call" : "Tool use";
    }
    for (size_t i = 0; i < array_length(simple); i++) {
        if (strcmp(type, simple[i].type) == 0) {
            return simple[i].label;
        }
    }
    if (strcmp(type, "assistant") == 0) {
        if (detail != NULL && strcmp(detail, "thinking") == 0) {
            return "Thinking";
        }
        return detail != NULL && strcmp(detail, "text") == 0 ? "Reply" : "Assistant";
    }
    if (strcmp(type, "user") == 0) {
        if (detail != NULL && strcmp(detail, "tool_result") == 0) {
            int error = find_child(c, block, "is_error");
            return error >= 0 && c->buf[c->tokens[error].start] == 't' ? "Tool error" : "Tool result";
        }
        text = find_child_string(c, find_child(c, 0, "origin"), "kind");
        return text != NULL && strcmp(text, "task-notification") == 0 ? "Task notification" : "User";
    }
    if (strcmp(type, "attachment") == 0) {
        return detail ? wmem_strdup_printf(pool, "Attachment: %s", detail) : "Attachment";
    }
    if (strcmp(type, "system") == 0) {
        if (detail != NULL && strcmp(detail, "compact_boundary") == 0) {
            return "Compaction";
        }
        if (detail != NULL && strcmp(detail, "stop_hook_summary") == 0) {
            return "Stop hook";
        }
        return detail ? wmem_strdup_printf(pool, "System: %s", detail) : "System";
    }
    if (strcmp(type, "queue-operation") == 0) {
        text = find_child_string(c, 0, "operation");
        return text ? wmem_strdup_printf(pool, "Queue: %s", text) : "Queue";
    }
    return type;
}

static bool
dissect_claude_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    json_heur_data_t *heur_data = (json_heur_data_t *)data;

    if (heur_data == NULL || heur_data->tokens == NULL || heur_data->num_tokens < 3 ||
        heur_data->tokens[0].type != JSMN_OBJECT) {
        return false;
    }

    claude_ctx_t ctx = {
        .tvb = tvb,
        .pinfo = pinfo,
        .buf = heur_data->buf,
        .tokens = heur_data->tokens,
        .num_tokens = heur_data->num_tokens,
    };
    const claude_ctx_t *c = &ctx;

    claude_state_init();

    /* Find the top-level members once; they are looked up many times. */
    ctx.top_keys = wmem_alloc_array(pinfo->pool, int, ctx.tokens[0].size + 1);
    for (int idx = 1; ctx.num_top_keys < ctx.tokens[0].size && idx + 1 < ctx.num_tokens; idx = next_token(c, idx)) {
        ctx.top_keys[ctx.num_top_keys++] = idx;
    }

    /* Every record has a type, and a session ID (or a message ID for file history). */
    const char *type = find_child_string(c, 0, "type");
    if (type == NULL || (find_child(c, 0, "sessionId") < 0 && find_child(c, 0, "messageId") < 0)) {
        return false;
    }

    const char *detail = NULL;
    const char *name = NULL;
    const char *action = NULL;
    int block = -1;     /* First content block of a message */
    bool is_prompt = is_human_prompt(c, type);
    if (strcmp(type, "system") == 0) {
        detail = find_child_string(c, 0, "subtype");
    } else if (strcmp(type, "attachment") == 0) {
        detail = find_child_string(c, find_child(c, 0, "attachment"), "type");
    } else if (strcmp(type, "user") == 0 || strcmp(type, "assistant") == 0) {
        int content = find_child(c, find_child(c, 0, "message"), "content");
        block = first_element(c, content);
        if (block >= 0) {
            detail = find_child_string(c, block, "type");
            if (detail && strcmp(detail, "tool_use") == 0) {
                name = find_child_string(c, block, "name");
                if (name) {
                    action = tool_action(c, name, block);
                }
            }
        }
    }

    /* Show the record as JSON in the packet bytes pane, not as hex. The JSON
     * dissector passes us a subset of the data source, so look up the
     * data source by the tvbuff it was created from. */
    set_data_source_media_type(get_data_source_by_tvb(pinfo, tvb_get_ds_tvb(tvb)),
        DS_MEDIA_TYPE_APPLICATION_JSON);

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "Claude");

    proto_item *ti = proto_tree_add_item(tree, proto_claude, tvb, 0, -1, ENC_NA);
    proto_item_append_text(ti, ", %s", type);
    proto_tree *claude_tree = proto_item_add_subtree(ti, ett_claude);

    /* Show how this event relates to the prompt that caused it. */
    claude_tap_t *tap = NULL;
    bool first_pass = !PINFO_FD_VISITED(pinfo);
    if (!first_pass) {
        tap = (claude_tap_t *)p_get_proto_data(wmem_file_scope(), pinfo, proto_claude, 1);
    }
    if (tap == NULL) {
        /* The first pass, or a frame that has no data from it (the text
         * is made again, and nothing is remembered). */
        tap = wmem_new0(first_pass ? wmem_file_scope() : pinfo->pool, claude_tap_t);
    }
    conversation_t *conv = find_prompt_conversation(c, is_prompt, tap);
    if (first_pass) {
        fill_tap(c, tap, type, detail, name, action, is_prompt);
        tap->info = wmem_strdup(wmem_file_scope(),
            fit_info(pinfo->pool, build_info(c, type, detail, name, action, block, is_prompt)));
        p_add_proto_data(wmem_file_scope(), pinfo, proto_claude, 1, tap);
    } else if (tap->info == NULL) {
        tap->info = fit_info(pinfo->pool, build_info(c, type, detail, name, action, block, is_prompt));
    }
    col_add_str(pinfo->cinfo, COL_INFO, tap->info);
    if (tap->prompt != 0) {
        tap_queue_packet(claude_tap, pinfo, tap);
    }
    proto_item_set_generated(proto_tree_add_string(claude_tree, hf_claude_event, tvb, 0, 0,
        event_label(c, type, detail, name, block, is_prompt)));
    if (action != NULL) {
        proto_item *ai = proto_tree_add_string(claude_tree, hf_claude_action, tvb, 0, 0,
            one_line(wmem_strdup(pinfo->pool, action)));
        proto_item_set_generated(ai);
    }
    if (conv != NULL) {
        proto_item *si = proto_tree_add_uint(claude_tree, hf_claude_stream, tvb, 0, 0, conv->conv_index);
        proto_item_set_generated(si);
    }
    relate_tools(c, claude_tree, first_pass);
    int thinking = find_child(c, 0, "thinkingDurationMs");
    if (thinking >= 0 && c->tokens[thinking].type == JSMN_PRIMITIVE) {
        char *end;
        const char *text = token_string(c, thinking);
        double ms = g_ascii_strtod(text, &end);
        if (end != text) {
            proto_item_set_generated(proto_tree_add_double(claude_tree, hf_claude_thinking_seconds, tvb, 0, 0, ms / 1000.0));
        }
    }
    uint64_t number;
    if (strcmp(type, "assistant") == 0 && context_tokens(c, &number)) {
        proto_item_set_generated(proto_tree_add_uint64(claude_tree, hf_claude_context_tokens, tvb, 0, 0, number));
    }
    if (detail != NULL && strcmp(detail, "total_tokens_reminder") == 0 &&
        tokens_left(c, find_child(c, 0, "attachment"), &number)) {
        proto_item_set_generated(proto_tree_add_uint64(claude_tree, hf_claude_tokens_left, tvb, 0, 0, number));
    }
    /* The tool of a tool use, or the tool that a tool result is for */
    const char *mcp_full = name;
    if (mcp_full == NULL && detail != NULL && strcmp(detail, "tool_result") == 0) {
        const char *use_id = find_child_string(c, block, "tool_use_id");
        mcp_full = use_id ? (const char *)wmem_map_lookup(tool_names, use_id) : NULL;
    }
    const char *mcp_server, *mcp_tool;
    if (mcp_name(c, mcp_full, &mcp_server, &mcp_tool)) {
        proto_item_set_generated(proto_tree_add_string(claude_tree, hf_claude_mcp_server, tvb, 0, 0, mcp_server));
        proto_item_set_generated(proto_tree_add_string(claude_tree, hf_claude_mcp_tool, tvb, 0, 0, mcp_tool));
    }
    if (tap != NULL) {
        if (tap->has_tokens) {
            proto_item_set_generated(proto_tree_add_uint64(claude_tree, hf_claude_new_tokens, tvb, 0, 0, tap->tokens));
        }
        if (tap->has_elapsed) {
            proto_item_set_generated(proto_tree_add_time(claude_tree, hf_claude_elapsed, tvb, 0, 0, &tap->elapsed));
        }
        if (tap->has_session) {
            proto_item_set_generated(proto_tree_add_uint64(claude_tree, hf_claude_session_tokens, tvb, 0, 0,
                tap->session_tokens));
            proto_item_set_generated(proto_tree_add_time(claude_tree, hf_claude_session_time, tvb, 0, 0,
                &tap->session_time));
        }
    }

    increment_dissection_depth(pinfo);
    dissect_members(c, claude_tree, 0, "", NULL);
    decrement_dissection_depth(pinfo);

    return true;
}

/* Statistics: one tree of the tokens used, one of the time taken. The prompts
 * are the top-level items and the events that used tokens or time are their
 * children. A node's count is its tokens, or its milliseconds. */
/* Sort by name, which is by frame number, unless the user picks another column. */
#define CLAUDE_STATS_FLAGS (ST_SORT_COL_NAME << ST_FLG_SRTCOL_SHIFT)

static void
claude_stats_init(stats_tree *st _U_)
{
}

static tap_packet_status
claude_stats_packet(stats_tree *st, int64_t value, const claude_tap_t *tap)
{
    if (tap->prompt == 0 || tap->prompt_label == NULL) {
        return TAP_PACKET_DONT_REDRAW;
    }
    /* Prompts are listed even when they used nothing. */
    if (tap->is_prompt) {
        increase_stat_node(st, tap->prompt_label, 0, true, 0);
        return TAP_PACKET_REDRAW;
    }
    if (value <= 0 || value > INT_MAX) {
        return TAP_PACKET_DONT_REDRAW;
    }
    int node = increase_stat_node(st, tap->prompt_label, 0, true, (int)value);
    increase_stat_node(st, tap->label, node, false, (int)value);
    return TAP_PACKET_REDRAW;
}

static tap_packet_status
claude_tokens_stats_packet(stats_tree *st, packet_info *pinfo _U_, epan_dissect_t *edt _U_,
    const void *p, tap_flags_t flags _U_)
{
    const claude_tap_t *tap = (const claude_tap_t *)p;
    return claude_stats_packet(st, tap->tokens, tap);
}

static tap_packet_status
claude_time_stats_packet(stats_tree *st, packet_info *pinfo _U_, epan_dissect_t *edt _U_,
    const void *p, tap_flags_t flags _U_)
{
    const claude_tap_t *tap = (const claude_tap_t *)p;
    return claude_stats_packet(st, tap->elapsed_ms, tap);
}

/* Register the fields of a table, and map their paths to table indexes + 1.
 * Returns their HF IDs, parallel to the table. */
static int *
register_field_defs(const claude_field_def_t *table, size_t n, wmem_map_t *by_path)
{
    /* The hf array must outlive registration. */
    hf_register_info *defs = wmem_alloc0_array(wmem_epan_scope(), hf_register_info, n);
    int *ids = wmem_alloc0_array(wmem_epan_scope(), int, n);

    for (size_t i = 0; i < n; i++) {
        defs[i].p_id = &ids[i];
        defs[i].hfinfo.name = table[i].name;
        defs[i].hfinfo.abbrev = table[i].abbrev;
        defs[i].hfinfo.type = table[i].type;
        defs[i].hfinfo.display = table[i].display;
        defs[i].hfinfo.strings = table[i].strings;
        wmem_map_insert(by_path, table[i].path, GINT_TO_POINTER((int)i + 1));
    }
    proto_register_field_array(proto_claude, defs, (int)n);
    return ids;
}

static void
common_register_claude_session(register_stat_group_t stat_group)
{
    static hf_register_info hf[] = {
        { &hf_claude_object,
            { "Object", "claude.object", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL } },
        { &hf_claude_array,
            { "Array", "claude.array", FT_NONE, BASE_NONE, NULL, 0x0, NULL, HFILL } },
        { &hf_claude_other,
            { "Field", "claude.field", FT_NONE, BASE_NONE, NULL, 0x0,
              "Value that is null, unknown, or doesn't match the field's type", HFILL } },
        { &hf_claude_tool_use,
            { "Tool use", "claude.tool_use", FT_STRING, BASE_NONE, NULL, 0x0,
              "Tool use ID, without the \"toolu_\" prefix", HFILL } },
        { &hf_claude_stream,
            { "Stream index", "claude.stream", FT_UINT32, BASE_DEC, NULL, 0x0,
              "Index of the conversation: a human prompt and the activity that followed it", HFILL } },
        { &hf_claude_use_frame,
            { "Request in frame", "claude.tool_use_frame", FT_FRAMENUM, BASE_NONE, FRAMENUM_TYPE(FT_FRAMENUM_REQUEST), 0x0,
              "The frame of the tool use that this is the result of", HFILL } },
        { &hf_claude_result_frame,
            { "Response in frame", "claude.tool_result_frame", FT_FRAMENUM, BASE_NONE, FRAMENUM_TYPE(FT_FRAMENUM_RESPONSE), 0x0,
              "The frame with the result of this tool use", HFILL } },
        { &hf_claude_thinking_seconds,
            { "Thinking duration (seconds)", "claude.thinking_duration_seconds", FT_DOUBLE, BASE_NONE | BASE_UNIT_STRING, UNS(&units_seconds), 0x0,
              "Time spent thinking, from thinkingDurationMs", HFILL } },
        { &hf_claude_new_tokens,
            { "New tokens", "claude.new_tokens", FT_UINT64, BASE_DEC, NULL, 0x0,
              "Tokens an API request used for new work: input, cache creation and output, but not the cached context it read. Shown once per request", HFILL } },
        { &hf_claude_elapsed,
            { "Time since previous event", "claude.elapsed_time", FT_RELATIVE_TIME, BASE_NONE, NULL, 0x0,
              "Time since the event this one follows (parentUuid)", HFILL } },
        { &hf_claude_session_tokens,
            { "Session new tokens", "claude.session.tokens", FT_UINT64, BASE_DEC, NULL, 0x0,
              "New tokens used in the session up to and including this event", HFILL } },
        { &hf_claude_session_time,
            { "Session time", "claude.session.time", FT_RELATIVE_TIME, BASE_NONE, NULL, 0x0,
              "Time since the first event of the session", HFILL } },
        { &hf_claude_event,
            { "Event", "claude.event", FT_STRING, BASE_NONE, NULL, 0x0,
              "A short label for what the record is: prompt, tool use, reply, ...", HFILL } },
        { &hf_claude_context_tokens,
            { "Context tokens", "claude.context_tokens", FT_UINT64, BASE_DEC, NULL, 0x0,
              "Size of the prompt of this API request: input, cache read and cache creation tokens", HFILL } },
        { &hf_claude_tokens_left,
            { "Tokens left", "claude.tokens_left", FT_UINT64, BASE_DEC, NULL, 0x0,
              "Tokens left, from a total tokens reminder", HFILL } },
        { &hf_claude_mcp_server,
            { "MCP server", "claude.mcp.server", FT_STRING, BASE_NONE, NULL, 0x0,
              "Server of an MCP tool, from the tool name", HFILL } },
        { &hf_claude_mcp_tool,
            { "MCP tool", "claude.mcp.tool", FT_STRING, BASE_NONE, NULL, 0x0,
              "Name of an MCP tool, without the server", HFILL } },
        { &hf_claude_action,
            { "Action", "claude.action", FT_STRING, BASE_NONE, NULL, 0x0,
              "What a tool use does, such as a command, URL or file path", HFILL } },
    };

    static int *ett[] = {
        &ett_claude,
        &ett_claude_group,
        &ett_claude_tool_use,
    };

    proto_claude = proto_register_protocol("Claude Code Session", "Claude", "claude");
    proto_register_field_array(proto_claude, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));

    claude_tap = register_tap("claude");
    /* The main windows add only "plugin" statistics trees to the Statistics
     * menu, so register them that way even though this isn't a plugin. */
    stats_tree_cfg *st = stats_tree_register_plugin("claude", "claude_tokens",
        "Claude" STATS_TREE_MENU_SEPARATOR "Tokens per Prompt", CLAUDE_STATS_FLAGS,
        claude_tokens_stats_packet, claude_stats_init, NULL);
    stats_tree_set_first_column_name(st, "Prompt / Action");
    stats_tree_set_group(st, stat_group);
    stats_tree_hide_columns(st, ST_HIDE_AVERAGE | ST_HIDE_MIN | ST_HIDE_MAX | ST_HIDE_BURST);
    stats_tree_set_natural_name_sort(st);
    st = stats_tree_register_plugin("claude", "claude_time",
        "Claude" STATS_TREE_MENU_SEPARATOR "Time per Prompt (ms)", CLAUDE_STATS_FLAGS,
        claude_time_stats_packet, claude_stats_init, NULL);
    stats_tree_set_first_column_name(st, "Prompt / Action");
    stats_tree_set_group(st, stat_group);
    stats_tree_hide_columns(st, ST_HIDE_AVERAGE | ST_HIDE_MIN | ST_HIDE_MAX | ST_HIDE_BURST);
    stats_tree_set_natural_name_sort(st);

    /* Known fields */
    scalar_by_path = wmem_map_new(wmem_epan_scope(), wmem_str_hash, g_str_equal);
    group_by_path = wmem_map_new(wmem_epan_scope(), wmem_str_hash, g_str_equal);
    null_by_path = wmem_map_new(wmem_epan_scope(), wmem_str_hash, g_str_equal);
    scalar_ids = register_field_defs(claude_scalar_field_defs, array_length(claude_scalar_field_defs), scalar_by_path);
    group_ids = register_field_defs(claude_group_field_defs, array_length(claude_group_field_defs), group_by_path);
    null_ids = register_field_defs(claude_null_field_defs, array_length(claude_null_field_defs), null_by_path);

    static ei_register_info ei[] = {
        { &ei_claude_type_mismatch,
            { "claude.type_mismatch", PI_PROTOCOL, PI_NOTE,
              "Value does not have the type of the field", EXPFILL } },
    };
    expert_module_t *expert_claude = expert_register_protocol(proto_claude);
    expert_register_field_array(expert_claude, ei, array_length(ei));
}

static void
common_reg_handoff_claude_session(void)
{
    heur_dissector_add("json", dissect_claude_heur, "Claude Code session over JSON",
        "claude_json", proto_claude, HEURISTIC_ENABLE);
}

void
proto_register_claude_session(void)
{
    common_register_claude_session(REGISTER_PACKET_STAT_GROUP_UNSORTED);
}

void
event_register_claude_session(void)
{
    /* Stratoshark lists log statistics in their own menu. */
    common_register_claude_session(REGISTER_LOG_STAT_GROUP_UNSORTED);
}

void
proto_reg_handoff_claude_session(void)
{
    common_reg_handoff_claude_session();
}

void
event_reg_handoff_claude_session(void)
{
    common_reg_handoff_claude_session();
}

/*
 * Editor modelines  -  https://www.wireshark.org/tools/modelines.html
 *
 * Local variables:
 * c-basic-offset: 4
 * tab-width: 8
 * indent-tabs-mode: nil
 * End:
 *
 * vi: set shiftwidth=4 tabstop=8 expandtab:
 * :indentSize=4:tabSize=8:noTabs=true:
 */
