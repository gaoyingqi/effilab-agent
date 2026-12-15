//! sidecar 的有限 ACP turn loop。
//!
//! 本模块把单个 prompt 的持久化、模型流、工具权限和终态收敛在一个有界回合中。
//! 每个实例只服务一个 prompt；跨 prompt 的状态通过 `prompt_id` 和 session journal 隔离。

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::rc::Rc;
use std::time::Duration;

use agent_client_protocol as acp;
use efflab_agent_contract::is_qualified_tool_name as contract_is_qualified_tool_name;
use serde_json::{Value, json};
use xai_acp_lib::AcpGatewaySender;

use crate::mcp_client::{McpCallResult, McpCancellationToken, McpError, McpRuntime};
use crate::model_client::{
    CancellationToken, HttpModelClient, ModelDelta, ModelError, ModelToolCall, ModelTurnRequest,
    ModelUsage,
};
use crate::session_store::{
    MAX_RECORD_ID_BYTES, MAX_RECORD_LINE_BYTES, SessionError, SessionRecord, SessionRepository,
};
#[cfg(debug_assertions)]
use crate::test_seam::TestSeam;

/// 调用方不填写真实 journal sequence；append 时由 store 盖章。
const UNASSIGNED_SEQUENCE: u64 = 0;

/// 单个 prompt 允许的最大工具回合数；达到上限后不再执行新工具。
///
/// 16 覆盖一次体检加后续只读核查。上限仍在，避免单轮无限调用工具。
pub const MAX_TOOL_ROUNDS: usize = 16;
/// 撞上工具回合上限时写入 journal，并放进进程内上下文的固定说明。
const TOOL_ROUND_LIMIT_NOTE: &str = "上轮已达到工具回合上限，模型请求的最后一批工具没有执行。请基于已有工具结果继续，不要从头重复只读查询。";

const NOOP_TOOL: &str = "GrokBuild:efflab_noop";
const ALLOW_ONCE: &str = "allow-once";
const REJECT_ONCE: &str = "reject-once";
const TOOL_RESULT: &str = "efflab noop completed";
const MCP_TOOL_RESULT: &str = "mcp tool completed";
const MCP_TOOL_FAILURE: &str = "mcp tool failed";
const MCP_TOOL_CANCELLED: &str = "mcp tool cancelled";
/// MCP 返回值进入下一次模型请求时的固定上限；journal 只保存上面的稳定摘要。
const MAX_MCP_MODEL_RESULT_BYTES: usize = 64 * 1024;
const TERMINAL_COMPLETED: &str = "completed";
const TERMINAL_CANCELLED: &str = "cancelled";
const TERMINAL_FAILED: &str = "failed";
const TERMINAL_REFUSED: &str = "refused";
const TERMINAL_MAX_TURN_REQUESTS: &str = "max_turn_requests";
/// 单条 ACP update 等待同一 outgoing writer 完成的上限，避免 transport 异常卡住 turn。
const NOTIFICATION_DELIVERY_TIMEOUT: Duration = Duration::from_secs(5);
/// usage 内部上报的 ACP ext notification 逻辑方法名；wire 上是 `_x.ai/turn_usage`，
/// Host 在投影前内部化该通知，不进 Kit event、journal 或 analytics。
const TURN_USAGE_METHOD: &str = "x.ai/turn_usage";
/// 会话级上下文占用估算的 ACP ext notification 逻辑方法名；wire 上是
/// `_x.ai/context_usage`，Host 投影为 live-only 的 `KitBlock::ContextUsage`。
const CONTEXT_USAGE_METHOD: &str = "x.ai/context_usage";
// 为 JSON line 的记录类型、id 和结构字段预留空间，避免正文刚好达到 line 上限。
const MAX_ASSISTANT_TEXT_BYTES: usize = MAX_RECORD_LINE_BYTES.saturating_sub(1024);

/// turn loop 的稳定错误分类；不携带 prompt、模型正文、工具参数或依赖错误正文。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnLoopError {
    /// session store 找不到当前 session。
    SessionNotFound,
    /// session store 读取或 append 失败。
    Session,
    /// 当前 session 是只读 legacy session。
    ReadOnly,
    /// 模型 client 返回了不可继续的错误；payload 是稳定 Kit 码。
    Model(&'static str),
    /// ACP gateway 已关闭或通知无法入队。
    Transport,
    /// 模型请求的工具不在审核后的 ready 交集内。
    ToolRejected,
    /// Host permission 请求失败或返回了非法选择。
    Permission,
}

impl TurnLoopError {
    /// 返回只包含固定字面量的回合错误码，供 ACP 错误映射和安全日志共用。
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::SessionNotFound => "turn_session_not_found",
            Self::Session => "turn_session_error",
            Self::ReadOnly => "turn_session_read_only",
            Self::Model(code) => code,
            Self::Transport => "turn_transport_error",
            Self::ToolRejected => "turn_tool_rejected",
            Self::Permission => "turn_permission_error",
        }
    }
}

impl fmt::Display for TurnLoopError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for TurnLoopError {}

/// 一个 prompt 的 admission、取消和 terminal 共享状态；cancel 与完成在此处线性化。
#[derive(Clone)]
pub struct TurnControl {
    state: Rc<RefCell<TurnControlState>>,
}

struct TurnControlState {
    cancellation: CancellationToken,
    terminal: TerminalState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TerminalState {
    Open,
    CancelRequested,
    Committed(TerminalKind),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TerminalKind {
    Completed,
    Cancelled,
    Failed,
    Refused,
    MaxTurnRequests,
}

/// 将内部 terminal kind 映射为固定 journal 状态与 ACP stop reason。
fn terminal_wire_values(kind: TerminalKind) -> (&'static str, acp::StopReason) {
    match kind {
        TerminalKind::Completed => (TERMINAL_COMPLETED, acp::StopReason::EndTurn),
        TerminalKind::Cancelled => (TERMINAL_CANCELLED, acp::StopReason::Cancelled),
        TerminalKind::Failed => (TERMINAL_FAILED, acp::StopReason::Refusal),
        TerminalKind::Refused => (TERMINAL_REFUSED, acp::StopReason::Refusal),
        TerminalKind::MaxTurnRequests => {
            (TERMINAL_MAX_TURN_REQUESTS, acp::StopReason::MaxTurnRequests)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TerminalClaim {
    kind: TerminalKind,
    should_persist: bool,
}

impl TurnControl {
    /// 创建一个尚未提交终态的 prompt control。
    pub(crate) fn new() -> Self {
        Self {
            state: Rc::new(RefCell::new(TurnControlState {
                cancellation: CancellationToken::new(),
                terminal: TerminalState::Open,
            })),
        }
    }

    /// 复制底层取消 token，供模型流和 permission 等待共同监听。
    pub(crate) fn cancellation(&self) -> CancellationToken {
        self.state.borrow().cancellation.clone()
    }

    /// 申请取消；terminal 已线性化后取消不会改写既有终态。
    pub(crate) fn request_cancel(&self) {
        let cancellation = {
            let mut state = self.state.borrow_mut();
            if matches!(state.terminal, TerminalState::Open) {
                state.terminal = TerminalState::CancelRequested;
            }
            state.cancellation.clone()
        };
        cancellation.cancel();
    }

    /// 取得唯一 terminal 提交权；取消若先到达则完成方必须提交 cancelled。
    fn claim_terminal(&self, requested: TerminalKind) -> TerminalClaim {
        let mut state = self.state.borrow_mut();
        match state.terminal {
            TerminalState::Open => {
                state.terminal = TerminalState::Committed(requested);
                TerminalClaim {
                    kind: requested,
                    should_persist: true,
                }
            }
            TerminalState::CancelRequested => {
                state.terminal = TerminalState::Committed(TerminalKind::Cancelled);
                TerminalClaim {
                    kind: TerminalKind::Cancelled,
                    should_persist: true,
                }
            }
            TerminalState::Committed(kind) => TerminalClaim {
                kind,
                should_persist: false,
            },
        }
    }
}

impl From<SessionError> for TurnLoopError {
    fn from(error: SessionError) -> Self {
        match error {
            SessionError::LegacyReadOnly => Self::ReadOnly,
            SessionError::NotFound => Self::SessionNotFound,
            SessionError::InvalidRecord | SessionError::Corrupt | SessionError::Io => Self::Session,
        }
    }
}

/// 一个已经绑定 repository、model 和 ACP gateway 的有限 turn loop。
pub struct TurnLoop {
    repository: SessionRepository,
    model: Rc<HttpModelClient>,
    mcp: McpRuntime,
    gateway: AcpGatewaySender<acp::AgentSide>,
    expected_tools: BTreeSet<String>,
    ready_tools: BTreeSet<String>,
    /// 已解析的系统提示词，作为每轮模型请求的第一条 system 消息。
    system_prompt: String,
    /// 已由 runtime config 校验的上下文压缩设置；V1 配置回退到固定默认。
    compact: crate::compact::CompactSettings,
    /// 同一进程内的模型上下文；跨 prompt 保留真实工具结果，不写入 journal。
    live: LiveTranscriptCache,
    /// debug 构建中的测试执行 spy；release 构建不携带测试接缝。
    #[cfg(debug_assertions)]
    test_seam: Option<TestSeam>,
}

impl TurnLoop {
    /// 构造只使用已注入依赖的 turn loop；不创建 MCP 子进程或读取外部配置。
    pub fn new(
        repository: SessionRepository,
        model: Rc<HttpModelClient>,
        mcp: McpRuntime,
        gateway: AcpGatewaySender<acp::AgentSide>,
        expected_tools: BTreeSet<String>,
        ready_tools: BTreeSet<String>,
        system_prompt: String,
        compact: crate::compact::CompactSettings,
        live: LiveTranscriptCache,
    ) -> Self {
        Self {
            repository,
            model,
            mcp,
            gateway,
            expected_tools,
            ready_tools,
            system_prompt,
            compact,
            live,
            #[cfg(debug_assertions)]
            test_seam: None,
        }
    }

    /// 安装 debug 构建专用测试 seam；release 构建不编译该接缝。
    #[cfg(debug_assertions)]
    pub(crate) fn with_test_seam(mut self, test_seam: Option<TestSeam>) -> Self {
        self.test_seam = test_seam;
        self
    }

    /// 执行一个 prompt：user 先落盘并通知，最后先落盘 terminal 再返回 response。
    pub async fn run_prompt(
        &self,
        session_id: &str,
        prompt_id: &str,
        user_text: &str,
        control: TurnControl,
    ) -> Result<acp::PromptResponse, TurnLoopError> {
        tracing::debug!(
            event = "turn_started",
            prompt_id_bytes = prompt_id.len(),
            user_text_bytes = user_text.len(),
            "sidecar turn loop 已进入 prompt"
        );
        let cancellation = control.cancellation();

        // 读取当前 session 只用于构造本轮模型快照；审核工具集合同时约束 legacy 读取。
        let session = self
            .repository
            .load_with_tool_policy(session_id, &self.expected_tools, &self.ready_tools)
            .await
            .map_err(|error| match error {
                SessionError::LegacyReadOnly => TurnLoopError::ReadOnly,
                other => TurnLoopError::from(other),
            })?;
        if session.read_only {
            tracing::debug!(event = "turn_rejected_read_only", "只读 session 拒绝 turn");
            return Err(TurnLoopError::ReadOnly);
        }

        let user_record = SessionRecord::user(UNASSIGNED_SEQUENCE, prompt_id, user_text);

        // 持久化成功是 user update 的前置条件，避免 Host 看到不可恢复的半个 prompt。
        self.repository
            .append(session_id, std::slice::from_ref(&user_record))
            .await
            .map_err(TurnLoopError::from)?;
        if let Err(error) = self
            .send_user_update(session_id, prompt_id, user_text)
            .await
        {
            tracing::debug!(event = "turn_user_update_failed", "user update 入队失败");
            return self
                .finish_failed(session_id, prompt_id, &control, error)
                .await;
        }

        // 重新加载以取得 store 盖章后的 sequence，供 compact 切分前缀。
        let session = self
            .repository
            .load_with_tool_policy(session_id, &self.expected_tools, &self.ready_tools)
            .await
            .map_err(TurnLoopError::from)?;
        let mut records = session.records;
        let compact_outcome = self
            .maybe_compact(session_id, prompt_id, &mut records, &cancellation)
            .await;
        if matches!(compact_outcome, CompactOutcome::Cancelled) {
            return self.finish_cancelled(session_id, prompt_id, &control).await;
        }
        let journal_messages = transcript_messages(&records, &self.system_prompt);
        // 压缩已改写 journal 时，旧的进程内快照和摘要重复，退回 journal。
        let mut messages = if matches!(compact_outcome, CompactOutcome::Applied) {
            self.live.forget(session_id);
            tracing::debug!(
                event = "live_transcript_skipped",
                reason = "compact_applied",
                "上下文已压缩，下一轮退回 journal"
            );
            journal_messages
        } else {
            self.live.resolve(
                session_id,
                &records,
                prompt_id,
                &self.system_prompt,
                user_text,
                journal_messages,
                self.compact.threshold_tokens(),
            )
        };
        let tool_definitions = self.tool_definitions();
        let mut assistant_text = String::new();
        let mut tool_rounds = 0_usize;

        loop {
            if cancellation.is_cancelled() {
                return self.finish_cancelled(session_id, prompt_id, &control).await;
            }

            // 每次循环只发起一次不可重试的模型调用；工具续回合由显式上限控制。
            let mut request = ModelTurnRequest::new(messages.clone());
            if !tool_definitions.is_empty() {
                request = request
                    .with_tools(tool_definitions.clone())
                    .with_tool_choice(json!("auto"));
            }
            let mut stream = match self.model.stream_turn(request, cancellation.clone()).await {
                Ok(stream) => stream,
                Err(ModelError::Cancelled) if cancellation.is_cancelled() => {
                    return self.finish_cancelled(session_id, prompt_id, &control).await;
                }
                Err(error) => {
                    tracing::debug!(
                        event = "turn_model_request_failed",
                        error_code = error.code(),
                        message_count = messages.len(),
                        "Model turn request failed"
                    );
                    return self
                        .finish_failed(
                            session_id,
                            prompt_id,
                            &control,
                            TurnLoopError::Model(error.code()),
                        )
                        .await;
                }
            };

            let mut model_text = String::new();
            let mut thought_text = String::new();
            let mut tool_calls = Vec::new();
            loop {
                match stream.recv().await {
                    Ok(Some(ModelDelta::Text(delta))) => {
                        if !append_bounded(&mut assistant_text, &delta) {
                            return self
                                .finish_failed(
                                    session_id,
                                    prompt_id,
                                    &control,
                                    TurnLoopError::Model("llm_response_too_large"),
                                )
                                .await;
                        }
                        model_text.push_str(&delta);
                        let snapshot = SessionRecord::assistant_snapshot(
                            UNASSIGNED_SEQUENCE,
                            prompt_id,
                            "assistant-text",
                            &assistant_text,
                            true,
                        );
                        if let Err(error) = self
                            .repository
                            .append(session_id, std::slice::from_ref(&snapshot))
                            .await
                        {
                            return self
                                .finish_failed(
                                    session_id,
                                    prompt_id,
                                    &control,
                                    TurnLoopError::from(error),
                                )
                                .await;
                        }
                        if let Err(error) = self
                            .send_assistant_delta(session_id, prompt_id, &delta)
                            .await
                        {
                            return self
                                .finish_failed(session_id, prompt_id, &control, error)
                                .await;
                        }
                    }
                    Ok(Some(ModelDelta::Thought(delta))) => {
                        // thinking 只经 ACP 展示，不写入 journal，也不进入下一轮模型 messages。
                        if !append_bounded(&mut thought_text, &delta) {
                            return self
                                .finish_failed(
                                    session_id,
                                    prompt_id,
                                    &control,
                                    TurnLoopError::Model("llm_response_too_large"),
                                )
                                .await;
                        }
                        if let Err(error) =
                            self.send_thought_delta(session_id, prompt_id, &delta).await
                        {
                            return self
                                .finish_failed(session_id, prompt_id, &control, error)
                                .await;
                        }
                    }
                    Ok(Some(ModelDelta::ToolCall(call))) => tool_calls.push(call),
                    Ok(Some(ModelDelta::Usage(usage))) => {
                        // usage 是尽力而为的内部遥测：上报失败只记日志，不影响回合。
                        self.report_turn_usage(session_id, prompt_id, &usage).await;
                    }
                    Ok(Some(ModelDelta::Done)) | Ok(None) => {
                        #[cfg(debug_assertions)]
                        if let Some(test_seam) = &self.test_seam {
                            test_seam.mark("model_done_consumed");
                        }
                        break;
                    }
                    Err(ModelError::Cancelled) if cancellation.is_cancelled() => {
                        return self.finish_cancelled(session_id, prompt_id, &control).await;
                    }
                    Err(error) => {
                        tracing::debug!(
                            event = "turn_model_stream_failed",
                            error_code = error.code(),
                            assistant_text_bytes = assistant_text.len(),
                            "Model SSE stream failed"
                        );
                        return self
                            .finish_failed(
                                session_id,
                                prompt_id,
                                &control,
                                TurnLoopError::Model(error.code()),
                            )
                            .await;
                    }
                }
            }

            if tool_calls.is_empty() {
                #[cfg(debug_assertions)]
                if let Some(test_seam) = &self.test_seam {
                    // 证明 [DONE] 已被消费；cancel-first 测试在此暂停后再绑定取消。
                    test_seam.wait_if_enabled("after_model_done").await;
                }
                return self
                    .finish_completed(session_id, prompt_id, &control, &messages, &assistant_text)
                    .await;
            }
            if tool_rounds >= MAX_TOOL_ROUNDS {
                tracing::debug!(
                    event = "turn_tool_round_limit",
                    limit = MAX_TOOL_ROUNDS,
                    "工具回合达到上限"
                );
                return self
                    .finish_max_tool_rounds(session_id, prompt_id, &control, messages)
                    .await;
            }

            let round = u32::try_from(tool_rounds).map_err(|_| TurnLoopError::Session)?;
            let tool_result = self
                .execute_tool_round(
                    session_id,
                    prompt_id,
                    round,
                    &model_text,
                    &tool_calls,
                    &cancellation,
                )
                .await;
            match tool_result {
                Ok(ToolRoundResult::Continue(tool_messages)) => {
                    let assistant_tool_message =
                        assistant_tool_message(&model_text, &thought_text, &tool_calls)?;
                    messages.push(assistant_tool_message);
                    messages.extend(tool_messages);
                    tool_rounds = tool_rounds.saturating_add(1);
                    // 工具 round 文本已由 AssistantToolCalls 承载；后续 snapshot 只记录普通 assistant 文本。
                    assistant_text.clear();
                    thought_text.clear();
                }
                Ok(ToolRoundResult::Cancelled) => {
                    return self.finish_cancelled(session_id, prompt_id, &control).await;
                }
                Ok(ToolRoundResult::Refused) => {
                    self.live.forget(session_id);
                    return self
                        .finish_terminal(session_id, prompt_id, &control, TerminalKind::Refused)
                        .await
                        .map(|(response, _)| response);
                }
                Err(error) => {
                    return self
                        .finish_failed(session_id, prompt_id, &control, error)
                        .await;
                }
            }
        }
    }

    /// 计算唯一的 approved∩ready 工具集。
    /// Chat Completions 协议会完整解析 tool_calls；真正可执行的只有 App 审核通过的工具，不含 bash。
    fn allowed_tools(&self) -> BTreeSet<String> {
        self.expected_tools
            .intersection(&self.ready_tools)
            .cloned()
            .collect()
    }

    /// 只向模型广告 approved∩ready 的 MCP schema 与固定无副作用 noop。
    fn tool_definitions(&self) -> Vec<Value> {
        let allowed_tools = self.allowed_tools();
        let mut definitions = self
            .mcp
            .model_tool_schemas()
            .into_iter()
            .filter(|definition| {
                definition["function"]["name"]
                    .as_str()
                    .is_some_and(|name| allowed_tools.contains(name))
            })
            .collect::<Vec<_>>();
        if allowed_tools.contains(NOOP_TOOL) {
            definitions.push(json!({
                "type": "function",
                "function": {
                    "name": NOOP_TOOL,
                    "description": "Perform the Efflab no-op operation.",
                    "parameters": {
                        "type": "object",
                        "properties": {},
                        "additionalProperties": false
                    }
                }
            }));
        }
        definitions
    }

    /// 发送已落盘的 user 文本；通知顶层 `_meta` 固定绑定当前 promptId。
    async fn send_user_update(
        &self,
        session_id: &str,
        prompt_id: &str,
        text: &str,
    ) -> Result<(), TurnLoopError> {
        let notification = acp::SessionNotification::new(
            session_id.to_owned(),
            acp::SessionUpdate::UserMessageChunk(acp::ContentChunk::new(acp::ContentBlock::Text(
                acp::TextContent::new(text),
            ))),
        )
        .meta(prompt_meta(prompt_id));
        self.enqueue_notification(notification).await
    }

    /// 发送每个模型文本 delta；累积文本只保存在当前 prompt 的局部状态。
    async fn send_assistant_delta(
        &self,
        session_id: &str,
        prompt_id: &str,
        delta: &str,
    ) -> Result<(), TurnLoopError> {
        let notification = acp::SessionNotification::new(
            session_id.to_owned(),
            acp::SessionUpdate::AgentMessageChunk(acp::ContentChunk::new(acp::ContentBlock::Text(
                acp::TextContent::new(delta),
            ))),
        )
        .meta(prompt_meta(prompt_id));
        self.enqueue_notification(notification).await
    }

    /// 发送推理增量；Host 投影为 thinking block，不进入模型 transcript。
    async fn send_thought_delta(
        &self,
        session_id: &str,
        prompt_id: &str,
        delta: &str,
    ) -> Result<(), TurnLoopError> {
        let notification = acp::SessionNotification::new(
            session_id.to_owned(),
            acp::SessionUpdate::AgentThoughtChunk(acp::ContentChunk::new(acp::ContentBlock::Text(
                acp::TextContent::new(delta),
            ))),
        )
        .meta(prompt_meta(prompt_id));
        self.enqueue_notification(notification).await
    }

    /// 将 ACP 通知放入唯一 gateway 队列，并等待同一 outgoing writer 完成。
    async fn enqueue_notification(
        &self,
        notification: acp::SessionNotification,
    ) -> Result<(), TurnLoopError> {
        let completion = self.gateway.forward_with_completion(notification);
        let result = tokio::time::timeout(NOTIFICATION_DELIVERY_TIMEOUT, completion)
            .await
            .map_err(|_| TurnLoopError::Transport)?
            .map_err(|_| TurnLoopError::Transport)?;
        result.map_err(|_| TurnLoopError::Transport)
    }

    /// 把模型 usage 经 ACP ext notification 上报 Host observer；该通道不进入
    /// Kit wire、journal 或 analytics，失败只记日志，绝不影响回合成败。
    async fn report_turn_usage(&self, session_id: &str, prompt_id: &str, usage: &ModelUsage) {
        let params = match serde_json::value::to_raw_value(&json!({
            "sessionId": session_id,
            "promptId": prompt_id,
            "usage": {
                "promptTokens": usage.prompt_tokens,
                "completionTokens": usage.completion_tokens,
                "totalTokens": usage.total_tokens
            }
        })) {
            Ok(params) => params,
            Err(_) => return,
        };
        let notification = acp::ExtNotification::new(TURN_USAGE_METHOD, params.into());
        let completion = self.gateway.forward_with_completion(notification);
        let delivered = tokio::time::timeout(NOTIFICATION_DELIVERY_TIMEOUT, completion).await;
        if !matches!(delivered, Ok(Ok(Ok(())))) {
            tracing::debug!(
                event = "turn_usage_report_failed",
                "模型 usage 内部上报未完成写入；仅丢失遥测，回合继续"
            );
        }
    }

    /// 由已验证 runtime config 驱动压缩阈值；debug 测试可通过 seam 文件压低，不走环境变量。
    fn compact_threshold_tokens_for_turn(&self) -> u64 {
        #[cfg(debug_assertions)]
        if let Some(tokens) = self
            .test_seam
            .as_ref()
            .and_then(TestSeam::compact_threshold_tokens)
        {
            return tokens;
        }
        self.compact.threshold_tokens()
    }

    /// 在首轮模型调用前按已验证窗口估算 token；超阈值则摘要更早回合。
    async fn maybe_compact(
        &self,
        session_id: &str,
        prompt_id: &str,
        records: &mut Vec<SessionRecord>,
        cancellation: &CancellationToken,
    ) -> CompactOutcome {
        let Some((prefix_end, covered_until)) = crate::compact::compact_prefix_end(records) else {
            return CompactOutcome::Skipped;
        };
        let current_messages = transcript_messages(records, &self.system_prompt);
        let estimated = crate::compact::estimate_messages_tokens(&current_messages);
        let threshold = self.compact_threshold_tokens_for_turn();
        if estimated < threshold {
            tracing::debug!(
                event = "turn_compact_skipped",
                estimated_tokens = estimated,
                threshold_tokens = threshold,
                "上下文未到压缩阈值"
            );
            return CompactOutcome::Skipped;
        }

        let mut compact_messages =
            transcript_messages(&records[..=prefix_end], &self.system_prompt);
        compact_messages.push(json!({
            "role": "user",
            "content": crate::compact::COMPACT_REQUEST_PROMPT
        }));
        tracing::debug!(
            event = "turn_compact_started",
            estimated_tokens = estimated,
            threshold_tokens = threshold,
            prefix_end,
            covered_until,
            "开始一次上下文压缩"
        );

        let request = ModelTurnRequest::new(compact_messages);
        let mut stream = match self.model.stream_turn(request, cancellation.clone()).await {
            Ok(stream) => stream,
            Err(ModelError::Cancelled) => return CompactOutcome::Cancelled,
            Err(error) => {
                tracing::debug!(
                    event = "turn_compact_failed",
                    error_code = error.code(),
                    "Model compaction request failed; continuing with full context"
                );
                return CompactOutcome::Skipped;
            }
        };

        let mut summary = String::new();
        let mut saw_tool_call = false;
        loop {
            match stream.recv().await {
                Ok(Some(ModelDelta::Text(delta))) => {
                    if !append_bounded(&mut summary, &delta) {
                        break;
                    }
                }
                Ok(Some(ModelDelta::Thought(_))) => {}
                Ok(Some(ModelDelta::ToolCall(_))) => {
                    saw_tool_call = true;
                }
                // compaction 请求的 usage 不属于当前 turn，丢弃。
                Ok(Some(ModelDelta::Usage(_))) => {}
                Ok(Some(ModelDelta::Done)) | Ok(None) => break,
                Err(ModelError::Cancelled) => return CompactOutcome::Cancelled,
                Err(error) => {
                    tracing::debug!(
                        event = "turn_compact_failed",
                        error_code = error.code(),
                        "Model compaction stream failed; continuing with full context"
                    );
                    return CompactOutcome::Skipped;
                }
            }
        }
        if saw_tool_call {
            tracing::debug!(
                event = "turn_compact_skipped",
                "压缩模型返回了工具调用，丢弃本次摘要"
            );
            return CompactOutcome::Skipped;
        }
        let summary = crate::compact::truncate_summary(&summary);
        if summary.is_empty() {
            tracing::debug!(event = "turn_compact_skipped", "压缩摘要为空，跳过落盘");
            return CompactOutcome::Skipped;
        }

        let record =
            SessionRecord::compact_summary(UNASSIGNED_SEQUENCE, prompt_id, covered_until, summary);
        if let Err(error) = self
            .repository
            .append(session_id, std::slice::from_ref(&record))
            .await
        {
            tracing::debug!(
                event = "turn_compact_failed",
                error_code = error.code(),
                "Persisting model compaction failed; continuing with full context"
            );
            return CompactOutcome::Skipped;
        }
        match self
            .repository
            .load_with_tool_policy(session_id, &self.expected_tools, &self.ready_tools)
            .await
        {
            Ok(session) => *records = session.records,
            Err(error) => {
                tracing::debug!(
                    event = "turn_compact_failed",
                    error_code = error.code(),
                    "Reload after model compaction failed; using in-memory summary"
                );
                records.push(record);
            }
        }
        tracing::debug!(
            event = "turn_compact_applied",
            "上下文压缩摘要已写入 journal"
        );
        CompactOutcome::Applied
    }

    /// 写入一条工具 journal；sequence 由 store 在 append 时盖章。
    /// display 是已序列化并校验过的显示载荷文本，供 replay 还原富卡片。
    async fn persist_tool_record(
        &self,
        session_id: &str,
        prompt_id: &str,
        round: u32,
        tool_call_id: &str,
        name: &str,
        detail: &str,
        status: &str,
        display: Option<String>,
    ) -> Result<(), TurnLoopError> {
        let record = SessionRecord::tool_in_round_display(
            UNASSIGNED_SEQUENCE,
            prompt_id,
            round,
            tool_call_id,
            name,
            detail,
            status,
            display,
        );
        self.repository
            .append(session_id, std::slice::from_ref(&record))
            .await
            .map_err(TurnLoopError::from)
    }

    /// 将已批准但尚未执行的剩余工具标为 cancelled，保持 journal 成对。
    async fn cancel_remaining_tools(
        &self,
        session_id: &str,
        prompt_id: &str,
        round: u32,
        remaining: impl IntoIterator<Item = (String, String)>,
    ) -> Result<(), TurnLoopError> {
        for (wire_call_id, name) in remaining {
            self.send_tool_status(
                session_id,
                prompt_id,
                &wire_call_id,
                &name,
                acp::ToolCallStatus::Failed,
                None,
            )
            .await?;
            self.persist_tool_record(
                session_id,
                prompt_id,
                round,
                &wire_call_id,
                &name,
                MCP_TOOL_CANCELLED,
                TERMINAL_CANCELLED,
                None,
            )
            .await?;
        }
        Ok(())
    }

    /// 先对本 round 全部工具做 permission，再串行执行已批准调用。
    ///
    /// ACP `toolCallId` 使用模型 `call.id`；不并行执行 MCP。拒绝或取消后，
    /// 已批准的工具仍会执行，其余调用只补 cancelled journal。
    async fn execute_tool_round(
        &self,
        session_id: &str,
        prompt_id: &str,
        round: u32,
        model_text: &str,
        calls: &[ModelToolCall],
        cancellation: &CancellationToken,
    ) -> Result<ToolRoundResult, TurnLoopError> {
        let allowed_tools = self.allowed_tools();

        // 先完整校验工具名、参数和调用 id，避免非法调用留下半个 round。
        let mut planned = Vec::with_capacity(calls.len());
        let mut seen_ids = BTreeSet::new();
        for call in calls {
            let Some(name) = call.name.as_deref() else {
                return Err(TurnLoopError::ToolRejected);
            };
            if !allowed_tools.contains(name) {
                tracing::debug!(
                    event = "turn_tool_rejected",
                    error_code = "turn_tool_not_approved",
                    "模型工具不在 approved ready 交集"
                );
                return Err(TurnLoopError::ToolRejected);
            }
            let mcp_arguments = if name == NOOP_TOOL {
                if !valid_noop_arguments(&call.arguments) {
                    tracing::debug!(
                        event = "turn_tool_arguments_rejected",
                        error_code = "turn_noop_arguments_invalid",
                        "拒绝非法 noop 调用"
                    );
                    return Err(TurnLoopError::ToolRejected);
                }
                None
            } else {
                let raw_arguments = if call.arguments.trim().is_empty() {
                    "{}"
                } else {
                    call.arguments.as_str()
                };
                let parsed = serde_json::from_str::<Value>(raw_arguments).map_err(|_| {
                    tracing::debug!(
                        event = "turn_tool_arguments_rejected",
                        error_code = "turn_mcp_arguments_invalid",
                        "拒绝非 JSON MCP 参数"
                    );
                    TurnLoopError::ToolRejected
                })?;
                if !parsed.is_object() {
                    tracing::debug!(
                        event = "turn_tool_arguments_rejected",
                        error_code = "turn_mcp_arguments_not_object",
                        "拒绝非 object MCP 参数"
                    );
                    return Err(TurnLoopError::ToolRejected);
                }
                Some(parsed)
            };
            let Some(model_call_id) = call.id.as_deref() else {
                tracing::debug!(
                    event = "turn_tool_arguments_rejected",
                    error_code = "turn_tool_call_id_missing",
                    "拒绝缺少调用 id 的工具请求"
                );
                return Err(TurnLoopError::ToolRejected);
            };
            if !is_safe_transcript_tool_id(model_call_id) {
                tracing::debug!(
                    event = "turn_tool_arguments_rejected",
                    error_code = "turn_tool_call_id_invalid",
                    "拒绝非法工具调用 id"
                );
                return Err(TurnLoopError::ToolRejected);
            }
            if !seen_ids.insert(model_call_id.to_owned()) {
                tracing::debug!(
                    event = "turn_tool_arguments_rejected",
                    error_code = "turn_tool_call_id_duplicate",
                    "拒绝同一 round 重复的工具调用 id"
                );
                return Err(TurnLoopError::ToolRejected);
            }
            planned.push((
                call,
                model_call_id.to_owned(),
                name.to_owned(),
                mcp_arguments,
            ));
        }

        // assistant tool_calls 只保存受控 name/id；原始 arguments 只进入后续模型请求。
        let safe_calls = planned
            .iter()
            .map(|(_, wire_call_id, name, _)| (wire_call_id.clone(), name.clone()))
            .collect::<Vec<_>>();
        let assistant = SessionRecord::assistant_tool_calls(
            UNASSIGNED_SEQUENCE,
            prompt_id,
            round,
            safe_calls,
            model_text,
        );
        self.repository
            .append(session_id, std::slice::from_ref(&assistant))
            .await
            .map_err(TurnLoopError::from)?;

        tracing::debug!(
            event = "turn_tool_round_permission_phase",
            tool_count = planned.len(),
            "开始对本 round 全部工具请求 permission"
        );

        // 阶段 1：全部 permission 完成后再执行；已 halt 的剩余调用只补 cancelled journal。
        let mut halt = None;
        let mut approved = Vec::new();
        for (call, wire_call_id, name, mcp_arguments) in planned {
            if halt.is_some() {
                self.persist_tool_record(
                    session_id,
                    prompt_id,
                    round,
                    &wire_call_id,
                    &name,
                    MCP_TOOL_CANCELLED,
                    TERMINAL_CANCELLED,
                    None,
                )
                .await?;
                continue;
            }

            self.persist_tool_record(
                session_id,
                prompt_id,
                round,
                &wire_call_id,
                &name,
                "permission pending",
                "pending",
                None,
            )
            .await?;
            self.send_tool_call(session_id, prompt_id, &wire_call_id, &name)
                .await?;

            let decision = self
                .request_permission(session_id, prompt_id, &wire_call_id, &name, cancellation)
                .await?;
            if matches!(decision, PermissionDecision::Cancelled)
                || (matches!(decision, PermissionDecision::Allowed) && cancellation.is_cancelled())
            {
                self.send_tool_status(
                    session_id,
                    prompt_id,
                    &wire_call_id,
                    &name,
                    acp::ToolCallStatus::Failed,
                    None,
                )
                .await?;
                self.persist_tool_record(
                    session_id,
                    prompt_id,
                    round,
                    &wire_call_id,
                    &name,
                    MCP_TOOL_CANCELLED,
                    TERMINAL_CANCELLED,
                    None,
                )
                .await?;
                halt = Some(ToolRoundHalt::Cancelled);
                continue;
            }
            if matches!(decision, PermissionDecision::Rejected) {
                self.send_tool_status(
                    session_id,
                    prompt_id,
                    &wire_call_id,
                    &name,
                    acp::ToolCallStatus::Failed,
                    None,
                )
                .await?;
                self.persist_tool_record(
                    session_id,
                    prompt_id,
                    round,
                    &wire_call_id,
                    &name,
                    "permission rejected",
                    "rejected",
                    None,
                )
                .await?;
                halt = Some(ToolRoundHalt::Refused);
                continue;
            }
            approved.push((call, wire_call_id, name, mcp_arguments));
        }

        tracing::debug!(
            event = "turn_tool_round_execute_phase",
            approved_count = approved.len(),
            halted = halt.is_some(),
            "开始串行执行已批准工具"
        );

        // 阶段 2：串行执行已批准工具；取消时给尚未执行的 approved 补 cancelled。
        let mut tool_messages = Vec::with_capacity(approved.len());
        let mut remaining = approved.into_iter();
        while let Some((call, wire_call_id, name, mcp_arguments)) = remaining.next() {
            if cancellation.is_cancelled() {
                self.send_tool_status(
                    session_id,
                    prompt_id,
                    &wire_call_id,
                    &name,
                    acp::ToolCallStatus::Failed,
                    None,
                )
                .await?;
                self.persist_tool_record(
                    session_id,
                    prompt_id,
                    round,
                    &wire_call_id,
                    &name,
                    MCP_TOOL_CANCELLED,
                    TERMINAL_CANCELLED,
                    None,
                )
                .await?;
                self.cancel_remaining_tools(
                    session_id,
                    prompt_id,
                    round,
                    remaining.map(|(_, id, name, _)| (id, name)),
                )
                .await?;
                return Ok(ToolRoundResult::Cancelled);
            }

            self.send_tool_status(
                session_id,
                prompt_id,
                &wire_call_id,
                &name,
                acp::ToolCallStatus::InProgress,
                None,
            )
            .await?;

            let (model_result, journal_detail, display) = if name == NOOP_TOOL {
                // 内置 noop 没有副作用；permission 之后此处是唯一的执行点。
                #[cfg(debug_assertions)]
                if let Some(test_seam) = &self.test_seam {
                    test_seam.record_execution();
                }
                (TOOL_RESULT.to_owned(), TOOL_RESULT, None)
            } else {
                let arguments = mcp_arguments.ok_or(TurnLoopError::ToolRejected)?;
                match self.call_mcp(&name, arguments, cancellation).await {
                    Ok(result) => {
                        let detail = if result.is_error {
                            "mcp tool returned error"
                        } else {
                            MCP_TOOL_RESULT
                        };
                        // display 已在 mcp_client 完成校验；它只给 UI，不进入模型结果。
                        (
                            safe_mcp_result_for_model(&result),
                            detail,
                            result.display.clone(),
                        )
                    }
                    Err(McpError::CallCancelled | McpError::RuntimeShutdown) => {
                        self.send_tool_status(
                            session_id,
                            prompt_id,
                            &wire_call_id,
                            &name,
                            acp::ToolCallStatus::Failed,
                            None,
                        )
                        .await?;
                        self.persist_tool_record(
                            session_id,
                            prompt_id,
                            round,
                            &wire_call_id,
                            &name,
                            MCP_TOOL_CANCELLED,
                            TERMINAL_CANCELLED,
                            None,
                        )
                        .await?;
                        self.cancel_remaining_tools(
                            session_id,
                            prompt_id,
                            round,
                            remaining.map(|(_, id, name, _)| (id, name)),
                        )
                        .await?;
                        return Ok(ToolRoundResult::Cancelled);
                    }
                    Err(error) => {
                        tracing::debug!(
                            event = "turn_mcp_call_failed",
                            error_code = error.code(),
                            "MCP 工具调用失败，向模型返回固定结果"
                        );
                        (MCP_TOOL_FAILURE.to_owned(), MCP_TOOL_FAILURE, None)
                    }
                }
            };

            // journal 保存固定摘要与已校验的 display（序列化文本）；MCP 的真实结果
            // 仍只进入当前模型回合。
            let journal_display = display
                .as_ref()
                .and_then(|value| serde_json::to_string(value).ok());
            self.persist_tool_record(
                session_id,
                prompt_id,
                round,
                &wire_call_id,
                &name,
                journal_detail,
                TERMINAL_COMPLETED,
                journal_display,
            )
            .await?;
            self.send_tool_status(
                session_id,
                prompt_id,
                &wire_call_id,
                &name,
                acp::ToolCallStatus::Completed,
                display.as_ref(),
            )
            .await?;

            let model_call_id = call.id.as_deref().ok_or(TurnLoopError::ToolRejected)?;
            tool_messages.push(json!({
                "role": "tool",
                "tool_call_id": model_call_id,
                "content": model_result
            }));
        }

        match halt {
            Some(ToolRoundHalt::Cancelled) => Ok(ToolRoundResult::Cancelled),
            Some(ToolRoundHalt::Refused) => Ok(ToolRoundResult::Refused),
            None => Ok(ToolRoundResult::Continue(tool_messages)),
        }
    }

    /// 将 sidecar cancellation 转发为 MCP token，并等待 call 完成清理。
    async fn call_mcp(
        &self,
        name: &str,
        arguments: Value,
        cancellation: &CancellationToken,
    ) -> Result<McpCallResult, McpError> {
        let mcp_cancellation = McpCancellationToken::new();
        let call = self
            .mcp
            .call_with_cancellation(name, arguments, mcp_cancellation.clone());
        tokio::pin!(call);
        tokio::select! {
            biased;
            result = &mut call => result,
            _ = cancellation.cancelled() => {
                mcp_cancellation.cancel();
                // 等待 MCP future 收敛，记录其稳定结果，避免取消 cleanup 错误被静默吞掉。
                if let Err(error) = (&mut call).await {
                    tracing::debug!(
                        event = "mcp_call_cancel_cleanup",
                        error_code = error.code(),
                        "MCP call cancel cleanup 返回稳定结果"
                    );
                }
                Err(McpError::CallCancelled)
            }
        }
    }

    /// 发送真实 ACP `session/update` tool call，不携带原始 arguments。
    async fn send_tool_call(
        &self,
        session_id: &str,
        prompt_id: &str,
        tool_call_id: &str,
        tool_name: &str,
    ) -> Result<(), TurnLoopError> {
        let call = acp::ToolCall::new(tool_call_id.to_owned(), tool_name.to_owned())
            .kind(acp::ToolKind::Execute)
            .status(acp::ToolCallStatus::Pending)
            .meta(prompt_meta(prompt_id));
        let notification = acp::SessionNotification::new(
            session_id.to_owned(),
            acp::SessionUpdate::ToolCall(call),
        )
        .meta(prompt_meta(prompt_id));
        self.enqueue_notification(notification).await
    }

    /// 发送安全的 tool 状态更新；公开 detail 固定，不回显工具参数或模型正文。
    /// 完成态可携带已校验的 display 显示载荷（raw_output.display），仅供 UI。
    async fn send_tool_status(
        &self,
        session_id: &str,
        prompt_id: &str,
        tool_call_id: &str,
        tool_name: &str,
        status: acp::ToolCallStatus,
        display: Option<&Value>,
    ) -> Result<(), TurnLoopError> {
        let mut fields = acp::ToolCallUpdateFields::new()
            .title(tool_name.to_owned())
            .status(status);
        // 显示载荷只随完成态下发；其他状态即使误传也不携带。
        if status == acp::ToolCallStatus::Completed
            && let Some(display) = display
        {
            fields = fields.raw_output(json!({"display": display}));
        }
        let update =
            acp::ToolCallUpdate::new(tool_call_id.to_owned(), fields).meta(prompt_meta(prompt_id));
        let notification = acp::SessionNotification::new(
            session_id.to_owned(),
            acp::SessionUpdate::ToolCallUpdate(update),
        )
        .meta(prompt_meta(prompt_id));
        self.enqueue_notification(notification).await
    }

    /// 发送 permission reverse request，并将取消与等待 Host 响应并行处理。
    async fn request_permission(
        &self,
        session_id: &str,
        prompt_id: &str,
        tool_call_id: &str,
        tool_name: &str,
        cancellation: &CancellationToken,
    ) -> Result<PermissionDecision, TurnLoopError> {
        let tool_call = acp::ToolCallUpdate::new(
            tool_call_id.to_owned(),
            acp::ToolCallUpdateFields::new()
                .title(tool_name.to_owned())
                .status(acp::ToolCallStatus::Pending),
        )
        .meta(prompt_meta(prompt_id));
        let request = acp::RequestPermissionRequest::new(
            session_id.to_owned(),
            tool_call,
            vec![
                acp::PermissionOption::new(
                    ALLOW_ONCE,
                    "Allow once",
                    acp::PermissionOptionKind::AllowOnce,
                ),
                acp::PermissionOption::new(
                    REJECT_ONCE,
                    "Reject once",
                    acp::PermissionOptionKind::RejectOnce,
                ),
            ],
        )
        .meta(prompt_meta(prompt_id));

        tracing::debug!(event = "turn_permission_requested", "等待 Host permission");
        let permission_future = acp::Client::request_permission(&self.gateway, request);
        tokio::pin!(permission_future);
        let response = tokio::select! {
            response = &mut permission_future => response.map_err(|_| TurnLoopError::Permission)?,
            _ = cancellation.cancelled() => {
                tracing::debug!(event = "turn_permission_cancelled", "permission 等待被取消");
                return Ok(PermissionDecision::Cancelled);
            }
        };

        match response.outcome {
            acp::RequestPermissionOutcome::Cancelled => Ok(PermissionDecision::Cancelled),
            acp::RequestPermissionOutcome::Selected(selected)
                if selected.option_id.to_string() == ALLOW_ONCE =>
            {
                Ok(PermissionDecision::Allowed)
            }
            acp::RequestPermissionOutcome::Selected(_) => Ok(PermissionDecision::Rejected),
            _ => Ok(PermissionDecision::Rejected),
        }
    }

    /// 追加完成快照后再以共享 control 提交 terminal，保证 journal 顺序可恢复。
    /// 终态成功后才把含真实工具结果的消息留在进程内，供下一句续接。
    async fn finish_completed(
        &self,
        session_id: &str,
        prompt_id: &str,
        control: &TurnControl,
        messages: &[Value],
        assistant_text: &str,
    ) -> Result<acp::PromptResponse, TurnLoopError> {
        if !assistant_text.is_empty() {
            let snapshot = SessionRecord::assistant_snapshot(
                UNASSIGNED_SEQUENCE,
                prompt_id,
                "assistant-text",
                assistant_text,
                false,
            );
            if let Err(error) = self
                .repository
                .append(session_id, std::slice::from_ref(&snapshot))
                .await
            {
                return self
                    .finish_failed(session_id, prompt_id, control, TurnLoopError::from(error))
                    .await;
            }
        }
        let result = self
            .finish_terminal(session_id, prompt_id, control, TerminalKind::Completed)
            .await?;
        if result.1 == TerminalKind::Completed {
            let mut stored = messages.to_vec();
            if !assistant_text.is_empty() {
                stored.push(json!({
                    "role": "assistant",
                    "content": assistant_text
                }));
            }
            self.live.remember(session_id, prompt_id, stored);
        }
        Ok(result.0)
    }

    /// 工具回合达到上限：先落固定说明，再提交 max_turn_requests，最后记住已执行的工具结果。
    async fn finish_max_tool_rounds(
        &self,
        session_id: &str,
        prompt_id: &str,
        control: &TurnControl,
        messages: Vec<Value>,
    ) -> Result<acp::PromptResponse, TurnLoopError> {
        let snapshot = SessionRecord::assistant_snapshot(
            UNASSIGNED_SEQUENCE,
            prompt_id,
            "assistant-text",
            TOOL_ROUND_LIMIT_NOTE,
            false,
        );
        if let Err(error) = self
            .repository
            .append(session_id, std::slice::from_ref(&snapshot))
            .await
        {
            return self
                .finish_failed(session_id, prompt_id, control, TurnLoopError::from(error))
                .await;
        }
        let mut stored = messages;
        stored.push(json!({
            "role": "assistant",
            "content": TOOL_ROUND_LIMIT_NOTE
        }));
        let result = self
            .finish_terminal(
                session_id,
                prompt_id,
                control,
                TerminalKind::MaxTurnRequests,
            )
            .await?;
        if result.1 == TerminalKind::MaxTurnRequests {
            self.live.remember(session_id, prompt_id, stored);
        }
        Ok(result.0)
    }

    /// 所有终态先取得唯一提交权并写 TurnTerminal，再把 PromptResponse 交给 ACP dispatcher。
    async fn finish_terminal(
        &self,
        session_id: &str,
        prompt_id: &str,
        control: &TurnControl,
        requested: TerminalKind,
    ) -> Result<(acp::PromptResponse, TerminalKind), TurnLoopError> {
        let claim = control.claim_terminal(requested);
        if claim.should_persist {
            let (status, stop_reason) = terminal_wire_values(claim.kind);
            let terminal = SessionRecord::turn_terminal(UNASSIGNED_SEQUENCE, prompt_id, status);
            self.repository
                .append(session_id, std::slice::from_ref(&terminal))
                .await
                .map_err(TurnLoopError::from)?;
            tracing::debug!(
                event = "turn_terminal_persisted",
                "turn terminal 已写入 journal"
            );
            #[cfg(debug_assertions)]
            if let Some(test_seam) = &self.test_seam {
                test_seam.mark("terminal_committed");
                test_seam.wait_if_enabled("after_terminal_claim").await;
            }
            // terminal 落盘后向 Host 报告当前会话上下文占用估算。上报整体移出
            // turn 关键路径：detached 任务内完成 journal 重载与通知入队，
            // PromptResponse 不等估算也不等通知写入，慢 IO 不再成为串行尾延迟。
            let repository = self.repository.clone();
            let expected_tools = self.expected_tools.clone();
            let ready_tools = self.ready_tools.clone();
            let system_prompt = self.system_prompt.clone();
            let compact = self.compact;
            let gateway = self.gateway.clone();
            let session = session_id.to_string();
            tokio::task::spawn_local(async move {
                report_context_usage(
                    repository,
                    expected_tools,
                    ready_tools,
                    system_prompt,
                    compact,
                    gateway,
                    session,
                )
                .await;
            });
            Ok((acp::PromptResponse::new(stop_reason), claim.kind))
        } else {
            // 防御性分支：同一 control 不重复追加 terminal，调用方复用已提交结果。
            let (_, stop_reason) = terminal_wire_values(claim.kind);
            Ok((acp::PromptResponse::new(stop_reason), claim.kind))
        }
    }

    /// 模型/transport 失败时仍先尝试写固定 failed terminal，错误正文不向 ACP 暴露。
    async fn finish_failed(
        &self,
        session_id: &str,
        prompt_id: &str,
        control: &TurnControl,
        cause: TurnLoopError,
    ) -> Result<acp::PromptResponse, TurnLoopError> {
        // 失败回合不能让下一句接在过期快照上。
        self.live.forget(session_id);
        match self
            .finish_terminal(session_id, prompt_id, control, TerminalKind::Failed)
            .await
        {
            Ok((response, TerminalKind::Cancelled)) => Ok(response),
            Ok(_) => Err(cause),
            Err(error) => Err(error),
        }
    }

    /// 取消不重试任何阶段，并将 cancelled terminal 作为 prompt 的唯一成功结果。
    async fn finish_cancelled(
        &self,
        session_id: &str,
        prompt_id: &str,
        control: &TurnControl,
    ) -> Result<acp::PromptResponse, TurnLoopError> {
        tracing::debug!(event = "turn_cancelled", "turn 收到取消信号");
        self.live.forget(session_id);
        self.finish_terminal(session_id, prompt_id, control, TerminalKind::Cancelled)
            .await
            .map(|(response, _)| response)
    }
}

/// 工具回合的安全结果；Refused 不再续模型，但阶段 1 已批准的工具仍会执行。
enum ToolRoundResult {
    Continue(Vec<Value>),
    Cancelled,
    Refused,
}

/// 压缩尝试的内部结果；失败时跳过压缩，不把 prompt 打成 session 错误。
enum CompactOutcome {
    Applied,
    Skipped,
    Cancelled,
}

/// permission 阶段的提前结束原因；已批准工具仍会在执行阶段跑完。
#[derive(Clone, Copy)]
enum ToolRoundHalt {
    Cancelled,
    Refused,
}

/// permission 的内部判定只保留固定状态，不保留 Host 原始 reply。
#[derive(Clone, Copy)]
enum PermissionDecision {
    Allowed,
    Rejected,
    Cancelled,
}

/// 生成每个 update/permission 使用的顶层 `_meta.promptId`。
fn prompt_meta(prompt_id: &str) -> acp::Meta {
    let mut meta = acp::Meta::new();
    meta.insert("promptId".to_owned(), Value::String(prompt_id.to_owned()));
    meta
}

/// 限制 assistant 累积快照大小，避免模型正文穿透 journal line 上限。
fn append_bounded(target: &mut String, delta: &str) -> bool {
    let Some(next_size) = target.len().checked_add(delta.len()) else {
        return false;
    };
    if next_size > MAX_ASSISTANT_TEXT_BYTES {
        return false;
    }
    target.push_str(delta);
    true
}

/// 只允许 noop 的空 object 参数；拒绝任何可能把敏感参数带入工具路径的值。
fn valid_noop_arguments(arguments: &str) -> bool {
    if arguments.trim().is_empty() {
        return true;
    }
    serde_json::from_str::<Value>(arguments)
        .ok()
        .and_then(|value| value.as_object().map(|object| object.is_empty()))
        .unwrap_or(false)
}

/// 为模型构造有界 MCP 结果；journal 只保存固定摘要，不写入真实返回正文。
fn safe_mcp_result_for_model(result: &McpCallResult) -> String {
    let Ok(encoded) = serde_json::to_string(result) else {
        return MCP_TOOL_FAILURE.to_owned();
    };
    if encoded.len() <= MAX_MCP_MODEL_RESULT_BYTES {
        encoded
    } else {
        MCP_TOOL_FAILURE.to_owned()
    }
}

/// 仅允许 noop 或 contract qualified MCP 名称进入可恢复 transcript。
pub(crate) fn is_safe_transcript_tool_name(name: &str) -> bool {
    (name == NOOP_TOOL || contract_is_qualified_tool_name(name))
        && name.len() <= MAX_RECORD_ID_BYTES
}

/// 用给定 journal 快照估算会话上下文占用并经 ACP ext notification 上报 Host。
/// 估算与 `x.ai/turn_usage` 的模型记账相互独立：该通道只承载估算值，不含
/// prompt/模型正文；任何失败只记日志并跳过，不阻塞、不改变调用方结果。
///
/// 通知以 fire-and-forget 入队，不等 outgoing writer 完成：估算快照是可以
/// 丢失的尽力信号，等待 writer（最长 NOTIFICATION_DELIVERY_TIMEOUT）只会把
/// 传输拥塞传染给上游调用方。
async fn report_context_usage(
    repository: SessionRepository,
    expected_tools: BTreeSet<String>,
    ready_tools: BTreeSet<String>,
    system_prompt: String,
    compact: crate::compact::CompactSettings,
    gateway: AcpGatewaySender<acp::AgentSide>,
    session_id: String,
) {
    let session = match repository
        .load_with_tool_policy(&session_id, &expected_tools, &ready_tools)
        .await
    {
        Ok(session) => session,
        Err(error) => {
            tracing::debug!(
                event = "context_usage_report_failed",
                error_code = error.code(),
                "会话加载失败，跳过上下文占用上报"
            );
            return;
        }
    };
    emit_context_usage_estimate(
        &session.records,
        &system_prompt,
        compact,
        &gateway,
        &session_id,
    );
}

/// 对已加载的 journal records 做一次占用估算并立即上报；同步、无等待，
/// 供重连/会话加载路径在不重读 journal 的情况下补发新 live 快照。
pub(crate) fn emit_context_usage_estimate(
    records: &[SessionRecord],
    system_prompt: &str,
    compact: crate::compact::CompactSettings,
    gateway: &AcpGatewaySender<acp::AgentSide>,
    session_id: &str,
) {
    let used_tokens_estimate =
        crate::compact::estimate_messages_tokens(&transcript_messages(records, system_prompt));
    let context_window_tokens = compact.context_window_tokens;
    // window 经 contract 校验大于零；估算允许超过 100%，如实反映超窗程度。
    let percent_estimate = used_tokens_estimate
        .saturating_mul(100)
        .checked_div(context_window_tokens)
        .unwrap_or(u64::MAX);
    let measured_at_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis())
        .ok()
        .and_then(|millis| u64::try_from(millis).ok())
        .unwrap_or(0);
    let params = match serde_json::value::to_raw_value(&json!({
        "sessionId": session_id,
        "usedTokensEstimate": used_tokens_estimate,
        "contextWindowTokens": context_window_tokens,
        "percentEstimate": percent_estimate,
        "measuredAtMs": measured_at_ms
    })) {
        Ok(params) => params,
        Err(_) => return,
    };
    let notification = acp::ExtNotification::new(CONTEXT_USAGE_METHOD, params.into());
    if !gateway.forward_fire_and_forget(notification) {
        tracing::debug!(
            event = "context_usage_report_failed",
            "上下文占用上报未能入队；仅丢失估算快照，调用方继续"
        );
    }
}

/// 进程内保留的一轮模型上下文。journal 不保存这份真实工具结果。
struct StoredLiveTranscript {
    prompt_id: String,
    messages: Vec<Value>,
}

/// 按 session 保存上一轮已经发给模型的消息。进程退出后自然消失。
#[derive(Clone, Default)]
pub struct LiveTranscriptCache {
    inner: Rc<RefCell<BTreeMap<String, StoredLiveTranscript>>>,
}

impl LiveTranscriptCache {
    /// 创建空缓存。每个 sidecar 进程一份，由 agent 状态持有。
    pub fn new() -> Self {
        Self::default()
    }

    /// 记住刚刚成功结束的 prompt。同一 session 只保留最新一份。
    pub(crate) fn remember(&self, session_id: &str, prompt_id: &str, messages: Vec<Value>) {
        self.inner.borrow_mut().insert(
            session_id.to_owned(),
            StoredLiveTranscript {
                prompt_id: prompt_id.to_owned(),
                messages,
            },
        );
        tracing::debug!(
            event = "live_transcript_stored",
            message_count = self
                .inner
                .borrow()
                .get(session_id)
                .map(|stored| stored.messages.len())
                .unwrap_or(0),
            "已记住本轮模型上下文"
        );
    }

    /// 丢掉某个 session 的进程内上下文。关闭、失败和取消都走这里。
    pub(crate) fn forget(&self, session_id: &str) {
        if self.inner.borrow_mut().remove(session_id).is_some() {
            tracing::debug!(
                event = "live_transcript_forgotten",
                "已丢弃进程内模型上下文"
            );
        }
    }

    /// 能对上上一轮终态时沿用真实工具结果，否则退回 journal 摘要。
    pub(crate) fn resolve(
        &self,
        session_id: &str,
        records: &[SessionRecord],
        prompt_id: &str,
        system_prompt: &str,
        new_user_text: &str,
        journal_messages: Vec<Value>,
        token_limit: u64,
    ) -> Vec<Value> {
        let guard = self.inner.borrow();
        let live = guard.get(session_id).map(|stored| LiveTranscriptView {
            prompt_id: stored.prompt_id.as_str(),
            messages: stored.messages.as_slice(),
        });
        select_prompt_messages(
            live,
            live_anchor(records, prompt_id),
            system_prompt,
            new_user_text,
            journal_messages,
            token_limit,
        )
    }
}

/// 选择函数看到的上一轮快照，不拥有缓存。
pub(crate) struct LiveTranscriptView<'a> {
    /// 快照对应的已结束 prompt。
    pub prompt_id: &'a str,
    /// 上一轮发给模型的消息，含真实工具结果。
    pub messages: &'a [Value],
}

/// 找到当前 prompt 之前最近的 turn terminal，作为能否续接的锚点。
fn live_anchor<'a>(records: &'a [SessionRecord], prompt_id: &str) -> Option<(&'a str, &'a str)> {
    let user_index = records.iter().rposition(
        |record| matches!(record, SessionRecord::User { prompt_id: id, .. } if id == prompt_id),
    )?;
    records[..user_index]
        .iter()
        .rev()
        .find_map(|record| match record {
            SessionRecord::TurnTerminal {
                prompt_id, status, ..
            } => Some((prompt_id.as_str(), status.as_str())),
            _ => None,
        })
}

/// 只有正常结束或工具上限结束的上一轮可以续接。失败和取消必须重读 journal。
fn live_status_continuable(status: &str) -> bool {
    status == TERMINAL_COMPLETED || status == TERMINAL_MAX_TURN_REQUESTS
}

/// 决定本轮发给模型的消息。命中缓存时只在末尾追加新的用户文本。
fn select_prompt_messages(
    live: Option<LiveTranscriptView<'_>>,
    anchor: Option<(&str, &str)>,
    system_prompt: &str,
    new_user_text: &str,
    journal_messages: Vec<Value>,
    token_limit: u64,
) -> Vec<Value> {
    let Some(live) = live else {
        tracing::debug!(
            event = "live_transcript_skipped",
            reason = "no_cache",
            "没有进程内上下文，使用 journal"
        );
        return journal_messages;
    };
    let Some((anchor_prompt, status)) = anchor else {
        tracing::debug!(
            event = "live_transcript_skipped",
            reason = "anchor_missing",
            "找不到上一轮终态，使用 journal"
        );
        return journal_messages;
    };
    if anchor_prompt != live.prompt_id || !live_status_continuable(status) {
        tracing::debug!(
            event = "live_transcript_skipped",
            reason = "anchor_mismatch",
            "上一轮终态对不上，使用 journal"
        );
        return journal_messages;
    }
    if live
        .messages
        .first()
        .and_then(|message| message["content"].as_str())
        != Some(system_prompt)
        || live
            .messages
            .first()
            .is_some_and(|message| message["role"] != "system")
    {
        tracing::debug!(
            event = "live_transcript_skipped",
            reason = "system_mismatch",
            "系统提示词已变化，使用 journal"
        );
        return journal_messages;
    }
    let mut continued = live.messages.to_vec();
    continued.push(json!({
        "role": "user",
        "content": new_user_text
    }));
    if crate::compact::estimate_messages_tokens(&continued) >= token_limit {
        tracing::debug!(
            event = "live_transcript_skipped",
            reason = "over_budget",
            token_limit,
            "进程内上下文超过压缩阈值，使用 journal"
        );
        return journal_messages;
    }
    tracing::debug!(
        event = "live_transcript_used",
        message_count = continued.len(),
        "下一轮沿用进程内工具结果"
    );
    continued
}

/// 将已持久化的白名单 records 转成模型上下文，并按 round 恢复成对消息。
fn transcript_messages(records: &[SessionRecord], system_prompt: &str) -> Vec<Value> {
    let mut messages = vec![json!({
        "role": "system",
        "content": system_prompt
    })];
    let compact = crate::compact::latest_compact(records);
    if let Some((summary, _)) = compact {
        messages.extend(crate::compact::summary_messages(summary));
    }
    let covered_until = compact.map(|(_, sequence)| sequence);
    let mut groups: Vec<(&SessionRecord, Vec<&SessionRecord>)> = Vec::new();

    // User 记录是 turn 边界；每个边界内独立恢复 assistant/tool 消息，避免跨 prompt 聚合。
    for record in records {
        if matches!(record, SessionRecord::CompactSummary { .. }) {
            continue;
        }
        if covered_until.is_some_and(|cut| record.sequence() <= cut) {
            continue;
        }
        if matches!(record, SessionRecord::User { .. }) {
            groups.push((record, Vec::new()));
        } else if let Some((_, events)) = groups.last_mut() {
            events.push(record);
        }
    }

    for (user, events) in groups {
        let SessionRecord::User { text, .. } = user else {
            continue;
        };
        messages.push(json!({ "role": "user", "content": text }));
        let mut rounds = BTreeMap::<u32, TranscriptRound>::new();
        // journal 已按 sequence 严格递增；marker 会消费它之前、同一 User 边界内的
        // snapshot run，因此同一工具 round 的文本只由 assistant tool_calls 消息承载。
        let mut pending_snapshot_text = None::<String>;

        for record in events {
            match record {
                SessionRecord::AssistantToolCalls {
                    round,
                    tool_calls,
                    text,
                    ..
                } => {
                    // journal 中 tool-call marker 位于流式 snapshot 之后；丢弃 marker 前的
                    // snapshot，避免 Chat Completions assistant 内容在恢复时重复。
                    pending_snapshot_text = None;
                    let entry = rounds.entry(*round).or_default();
                    if entry.assistant_calls.is_some() {
                        // 同一 round 出现多个 assistant marker 时无法证明唯一的调用集合。
                        entry.invalid = true;
                    }
                    let mut ids = BTreeSet::new();
                    let mut calls = Vec::with_capacity(tool_calls.len());
                    if tool_calls.is_empty() {
                        entry.invalid = true;
                    }
                    for call in tool_calls {
                        let safe = is_safe_transcript_tool_id(&call.tool_call_id)
                            && is_safe_transcript_tool_name(&call.name)
                            && ids.insert(call.tool_call_id.as_str());
                        if !safe {
                            entry.invalid = true;
                        }
                        calls.push((call.tool_call_id.clone(), call.name.clone()));
                    }
                    entry.assistant_calls = Some(calls);
                    entry.text = text.clone();
                }
                SessionRecord::Tool {
                    round,
                    tool_call_id,
                    name,
                    status,
                    ..
                } => {
                    let entry = rounds.entry(*round).or_default();
                    if !is_safe_transcript_tool_id(tool_call_id)
                        || !is_safe_transcript_tool_name(name)
                    {
                        // unsafe record 必须让整个 round 失效，不能只丢弃这一条。
                        entry.invalid = true;
                    }
                    if entry
                        .tool_records
                        .iter()
                        .any(|record| record.tool_call_id == *tool_call_id && record.name != *name)
                    {
                        // 同一调用 id 绑定多个工具名时，assistant/tool 配对不再可信。
                        entry.invalid = true;
                    }
                    entry.tool_records.push(TranscriptToolRecord {
                        tool_call_id: tool_call_id.clone(),
                        name: name.clone(),
                        status: status.clone(),
                    });
                }
                SessionRecord::AssistantSnapshot { text, .. } => {
                    pending_snapshot_text = Some(text.clone());
                }
                SessionRecord::User { .. }
                | SessionRecord::TurnTerminal { .. }
                | SessionRecord::CompactSummary { .. } => {}
            }
        }
        let final_text = pending_snapshot_text;

        // assistant marker 与所有 Tool record 必须组成一个完整、可持久化的 round。
        for round in rounds.into_values() {
            let calls = round
                .assistant_calls
                .clone()
                .unwrap_or_else(|| unique_tool_calls(&round.tool_records));
            if round.invalid
                || calls.is_empty()
                || round.tool_records.is_empty()
                || !tool_records_match_calls(&calls, &round.tool_records)
                || calls.iter().any(|(id, _)| {
                    !round.tool_records.iter().any(|record| {
                        record.tool_call_id == *id && record.status == TERMINAL_COMPLETED
                    })
                })
            {
                continue;
            }
            let tool_calls = calls
                .iter()
                .map(|(id, name)| {
                    json!({
                        "id": id,
                        "type": "function",
                        "function": { "name": name, "arguments": "{}" }
                    })
                })
                .collect::<Vec<_>>();
            messages.push(json!({
                "role": "assistant",
                "content": if round.text.is_empty() {
                    Value::Null
                } else {
                    Value::String(round.text)
                },
                "tool_calls": tool_calls
            }));
            for (tool_call_id, name) in calls {
                let content = if name == NOOP_TOOL {
                    TOOL_RESULT
                } else {
                    MCP_TOOL_RESULT
                };
                messages.push(json!({
                    "role": "tool",
                    "tool_call_id": tool_call_id,
                    "content": content
                }));
            }
        }

        if let Some(text) = final_text.filter(|text| !text.is_empty()) {
            // marker 之前的 snapshot 已在上面按 journal sequence 关联到工具 round；此处的
            // pending snapshot 位于最后一个 marker 之后，始终是后续普通 assistant 消息。
            messages.push(json!({ "role": "assistant", "content": text }));
        }
    }
    messages
}

/// tool-call id 复用 session journal 的 identifier 边界，防止恢复生成不可持久化消息。
fn is_safe_transcript_tool_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_RECORD_ID_BYTES && !value.chars().any(char::is_control)
}

/// 从旧 Tool-only journal 按首次出现顺序去重调用元数据。
fn unique_tool_calls(records: &[TranscriptToolRecord]) -> Vec<(String, String)> {
    let mut calls = Vec::new();
    for record in records {
        if !calls.iter().any(|(id, _)| id == &record.tool_call_id) {
            calls.push((record.tool_call_id.clone(), record.name.clone()));
        }
    }
    calls
}

/// 校验 assistant 调用集合与全部 Tool record 的 id/name 关系。
fn tool_records_match_calls(calls: &[(String, String)], records: &[TranscriptToolRecord]) -> bool {
    records.iter().all(|record| {
        calls
            .iter()
            .any(|(id, name)| id == &record.tool_call_id && name == &record.name)
    })
}

#[derive(Default)]
struct TranscriptRound {
    assistant_calls: Option<Vec<(String, String)>>,
    tool_records: Vec<TranscriptToolRecord>,
    invalid: bool,
    text: String,
}

struct TranscriptToolRecord {
    tool_call_id: String,
    name: String,
    status: String,
}

/// 构造当前模型回合的 assistant tool-call 消息；参数只留在模型内部请求，不进日志/journal。
fn assistant_tool_message(
    text: &str,
    reasoning: &str,
    calls: &[ModelToolCall],
) -> Result<Value, TurnLoopError> {
    let mut tool_calls = Vec::with_capacity(calls.len());
    for call in calls {
        let id = call.id.as_deref().ok_or(TurnLoopError::ToolRejected)?;
        let name = call.name.as_deref().ok_or(TurnLoopError::ToolRejected)?;
        let arguments = if call.arguments.trim().is_empty() {
            "{}"
        } else {
            call.arguments.as_str()
        };
        tool_calls.push(json!({
            "id": id,
            "type": "function",
            "function": {
                "name": name,
                "arguments": arguments
            }
        }));
    }
    let mut message = json!({
        "role": "assistant",
        "content": if text.is_empty() { Value::Null } else { Value::String(text.to_owned()) },
        "tool_calls": tool_calls
    });
    if !reasoning.is_empty() {
        message["reasoning_content"] = Value::String(reasoning.to_owned());
    }
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::{
        LiveTranscriptView, MAX_TOOL_ROUNDS, MCP_TOOL_RESULT, NOOP_TOOL, SessionRecord,
        TOOL_ROUND_LIMIT_NOTE, TerminalClaim, TerminalKind, TurnControl,
        is_safe_transcript_tool_name, live_anchor, select_prompt_messages, transcript_messages,
    };
    use crate::session_store::MAX_RECORD_ID_BYTES;
    use serde_json::json;

    /// completion 与 cancel 的先后顺序必须在共享 control 上线性化，且迟到 terminal 不再持久化。
    #[test]
    fn completion_cancel_race_has_one_winning_terminal_claim() {
        let completion_first = TurnControl::new();
        let completed = completion_first.claim_terminal(TerminalKind::Completed);
        assert_eq!(
            completed,
            TerminalClaim {
                kind: TerminalKind::Completed,
                should_persist: true
            }
        );
        completion_first.request_cancel();
        assert_eq!(
            completion_first.claim_terminal(TerminalKind::Cancelled),
            TerminalClaim {
                kind: TerminalKind::Completed,
                should_persist: false
            }
        );

        let cancel_first = TurnControl::new();
        cancel_first.request_cancel();
        assert_eq!(
            cancel_first.claim_terminal(TerminalKind::Completed),
            TerminalClaim {
                kind: TerminalKind::Cancelled,
                should_persist: true
            }
        );
        assert_eq!(
            cancel_first.claim_terminal(TerminalKind::Cancelled),
            TerminalClaim {
                kind: TerminalKind::Cancelled,
                should_persist: false
            }
        );
    }

    /// tool segment 允许超过 64 bytes，但 server 与 qualified identifier 仍有独立边界。
    #[test]
    fn transcript_tool_name_validation_keeps_server_and_storage_boundaries() {
        let long_tool = format!("tool-{}", "x".repeat(65));
        assert_eq!(long_tool.len(), 70);
        assert!(is_safe_transcript_tool_name(&format!(
            "server__{long_tool}"
        )));
        assert!(!is_safe_transcript_tool_name(&format!(
            "{}__{long_tool}",
            "s".repeat(65)
        )));
        assert!(!is_safe_transcript_tool_name(&format!(
            "server__{}",
            "x".repeat(1023)
        )));
    }

    #[test]
    fn transcript_tool_name_validation_rejects_non_contract_qualified_names() {
        for invalid in [
            "server",
            "server__",
            "server__bad.name",
            "server__bad name",
            "server__search__extra",
            "GrokBuild:*",
        ] {
            assert!(
                !is_safe_transcript_tool_name(invalid),
                "非法 qualified tool name 不得进入 transcript/replay: {invalid:?}"
            );
        }
        assert!(is_safe_transcript_tool_name(NOOP_TOOL));
    }

    /// syntax 非法的 v1 工具 round 必须从模型 transcript 中整体隐藏。
    #[test]
    fn transcript_recovery_hides_invalid_qualified_tool_round() {
        let invalid_name = "server__bad.name";
        let records = vec![
            SessionRecord::user(1, "prompt-invalid", "use historical tool"),
            SessionRecord::assistant_tool_calls(
                2,
                "prompt-invalid",
                0,
                [("tool-1".to_owned(), invalid_name.to_owned())],
                "",
            ),
            SessionRecord::tool_in_round(
                3,
                "prompt-invalid",
                0,
                "tool-1",
                invalid_name,
                "historical tool",
                "completed",
            ),
        ];

        let messages = transcript_messages(&records, crate::MINIMAL_SYSTEM_PROMPT);
        assert_eq!(
            messages
                .iter()
                .filter(|message| message["role"] == "user")
                .count(),
            1
        );
        assert!(
            messages
                .iter()
                .all(|message| { message["role"] != "tool" && !message["tool_calls"].is_array() })
        );
    }

    /// 超过共享 journal identifier 边界的工具 round 必须从模型 transcript 中整体隐藏。
    #[test]
    fn transcript_recovery_hides_unpersistable_tool_round() {
        let name = format!("server__{}", "x".repeat(MAX_RECORD_ID_BYTES));
        let records = vec![
            SessionRecord::user(1, "prompt-boundary", "use boundary tool"),
            SessionRecord::assistant_tool_calls(
                2,
                "prompt-boundary",
                0,
                [("tool-1".to_owned(), name.clone())],
                "",
            ),
            SessionRecord::tool_in_round(
                3,
                "prompt-boundary",
                0,
                "tool-1",
                name,
                "mcp tool completed",
                "completed",
            ),
        ];

        let messages = transcript_messages(&records, crate::MINIMAL_SYSTEM_PROMPT);
        assert!(
            messages
                .iter()
                .all(|message| { message["role"] != "tool" && !message["tool_calls"].is_array() })
        );
    }

    /// 同一 v1 assistant tool round 混入不可持久化名称时，不能只恢复安全调用。
    #[test]
    fn transcript_recovery_skips_mixed_v1_tool_round_as_one_unit() {
        let unsafe_name = format!("server__{}", "x".repeat(MAX_RECORD_ID_BYTES));
        let records = vec![
            SessionRecord::user(1, "prompt-v1-mixed", "use tools"),
            SessionRecord::assistant_snapshot(
                2,
                "prompt-v1-mixed",
                "before-tools",
                "before tool round",
                true,
            ),
            SessionRecord::assistant_tool_calls(
                3,
                "prompt-v1-mixed",
                1,
                [
                    ("safe-call".to_owned(), "GrokBuild:efflab_noop".to_owned()),
                    ("unsafe-call".to_owned(), unsafe_name.clone()),
                ],
                "tool round text",
            ),
            SessionRecord::tool_in_round(
                4,
                "prompt-v1-mixed",
                1,
                "safe-call",
                "GrokBuild:efflab_noop",
                "safe completed",
                "completed",
            ),
            SessionRecord::tool_in_round(
                5,
                "prompt-v1-mixed",
                1,
                "unsafe-call",
                unsafe_name,
                "unsafe completed",
                "completed",
            ),
            SessionRecord::assistant_snapshot(
                6,
                "prompt-v1-mixed",
                "after-tools",
                "independent follow-up",
                false,
            ),
        ];

        let messages = transcript_messages(&records, crate::MINIMAL_SYSTEM_PROMPT);
        assert!(messages.iter().any(|message| {
            message["role"] == "assistant" && message["content"] == "independent follow-up"
        }));
        assert!(
            !messages.iter().any(|message| {
                message["role"] == "assistant" && message["tool_calls"].is_array()
            })
        );
        assert!(!messages.iter().any(|message| message["role"] == "tool"));
        assert!(!messages.iter().any(|message| {
            message["role"] == "assistant" && message["content"] == "before tool round"
        }));
    }

    /// 旧 Tool-only v1 round 混入不可持久化名称时，也必须按整组跳过。
    #[test]
    fn transcript_recovery_skips_mixed_tool_only_round_as_one_unit() {
        let unsafe_name = format!("server__{}", "x".repeat(MAX_RECORD_ID_BYTES));
        let records = vec![
            SessionRecord::user(1, "prompt-legacy-mixed", "use tools"),
            SessionRecord::tool_in_round(
                2,
                "prompt-legacy-mixed",
                3,
                "safe-call",
                "GrokBuild:efflab_noop",
                "safe completed",
                "completed",
            ),
            SessionRecord::tool_in_round(
                3,
                "prompt-legacy-mixed",
                3,
                "unsafe-call",
                unsafe_name,
                "unsafe completed",
                "completed",
            ),
            SessionRecord::assistant_snapshot(
                4,
                "prompt-legacy-mixed",
                "after-tools",
                "legacy follow-up",
                false,
            ),
        ];

        let messages = transcript_messages(&records, crate::MINIMAL_SYSTEM_PROMPT);
        assert!(messages.iter().any(|message| {
            message["role"] == "assistant" && message["content"] == "legacy follow-up"
        }));
        assert!(
            !messages.iter().any(|message| {
                message["role"] == "assistant" && message["tool_calls"].is_array()
            })
        );
        assert!(!messages.iter().any(|message| message["role"] == "tool"));
    }

    /// transcript 必须按 journal sequence 保留多个 tool call 与 tool result 的成对顺序。
    #[test]
    fn transcript_recovery_preserves_tool_call_journal_order() {
        let records = vec![
            SessionRecord::user(1, "prompt-tools", "use tools"),
            SessionRecord::tool(
                2,
                "prompt-tools",
                "tool-2",
                "GrokBuild:efflab_noop",
                "permission pending",
                "pending",
            ),
            SessionRecord::tool(
                3,
                "prompt-tools",
                "tool-10",
                "GrokBuild:efflab_noop",
                "permission pending",
                "pending",
            ),
            SessionRecord::tool(
                4,
                "prompt-tools",
                "tool-2",
                "GrokBuild:efflab_noop",
                "efflab noop completed",
                "completed",
            ),
            SessionRecord::tool(
                5,
                "prompt-tools",
                "tool-10",
                "GrokBuild:efflab_noop",
                "efflab noop completed",
                "completed",
            ),
        ];

        let messages = transcript_messages(&records, crate::MINIMAL_SYSTEM_PROMPT);
        let assistant = messages
            .iter()
            .find(|message| message["role"] == "assistant")
            .expect("工具 transcript 必须恢复 assistant 消息");
        let tool_calls = assistant["tool_calls"]
            .as_array()
            .expect("assistant 消息必须包含 tool_calls");
        assert_eq!(
            tool_calls
                .iter()
                .filter_map(|call| call["id"].as_str())
                .collect::<Vec<_>>(),
            ["tool-2", "tool-10"]
        );

        let tool_results = messages
            .iter()
            .filter(|message| message["role"] == "tool")
            .map(|message| message["tool_call_id"].as_str())
            .collect::<Option<Vec<_>>>();
        assert_eq!(tool_results, Some(vec!["tool-2", "tool-10"]));
    }

    /// 工具 round 后的普通 assistant snapshot 即使文本相同也必须独立恢复。
    #[test]
    fn transcript_recovery_keeps_identical_follow_up_text_after_tool_round() {
        let records = vec![
            SessionRecord::user(1, "prompt-mixed", "mixed"),
            SessionRecord::assistant_snapshot(
                2,
                "prompt-mixed",
                "assistant-text",
                "same-round text",
                true,
            ),
            SessionRecord::assistant_tool_calls(
                3,
                "prompt-mixed",
                0,
                [("tool-4".to_owned(), "GrokBuild:efflab_noop".to_owned())],
                "same-round text",
            ),
            SessionRecord::tool_in_round(
                4,
                "prompt-mixed",
                0,
                "tool-4",
                "GrokBuild:efflab_noop",
                "efflab noop completed",
                "completed",
            ),
            SessionRecord::assistant_snapshot(
                5,
                "prompt-mixed",
                "assistant-text",
                "same-round text",
                false,
            ),
            SessionRecord::turn_terminal(6, "prompt-mixed", "completed"),
        ];

        let messages = transcript_messages(&records, crate::MINIMAL_SYSTEM_PROMPT);
        assert_eq!(
            messages
                .iter()
                .filter(|message| {
                    message["role"] == "assistant" && message["content"] == "same-round text"
                })
                .count(),
            2,
            "工具 round 文本与相同文本的后续普通 assistant snapshot 都必须保留: {messages:?}"
        );
        let tool_call_index = messages
            .iter()
            .position(|message| message["role"] == "assistant" && message["tool_calls"].is_array())
            .expect("必须恢复 assistant tool_calls");
        assert_eq!(messages[tool_call_index]["content"], "same-round text");
        assert_eq!(
            messages[tool_call_index]["tool_calls"][0]["function"]["arguments"],
            "{}"
        );
        assert_eq!(messages[tool_call_index + 1]["role"], "tool");
        assert_eq!(messages[tool_call_index + 1]["tool_call_id"], "tool-4");
        let follow_up = messages
            .iter()
            .skip(tool_call_index + 2)
            .find(|message| message["role"] == "assistant")
            .expect("相同文本的后续普通 assistant 不得被全局去重误删");
        assert_eq!(follow_up["content"], "same-round text");
        assert!(follow_up.get("tool_calls").is_none() || follow_up["tool_calls"].is_null());
    }

    /// 后续普通 assistant 文本与工具 round 文本不同时必须保留，且参数仍固定为安全 `{}`。
    #[test]
    fn transcript_recovery_keeps_follow_up_assistant_text() {
        let records = vec![
            SessionRecord::user(1, "prompt-mixed", "mixed"),
            SessionRecord::assistant_snapshot(
                2,
                "prompt-mixed",
                "assistant-text",
                "same-round text",
                true,
            ),
            SessionRecord::assistant_tool_calls(
                3,
                "prompt-mixed",
                0,
                [("tool-4".to_owned(), "GrokBuild:efflab_noop".to_owned())],
                "same-round text",
            ),
            SessionRecord::tool_in_round(
                4,
                "prompt-mixed",
                0,
                "tool-4",
                "GrokBuild:efflab_noop",
                "efflab noop completed",
                "completed",
            ),
            SessionRecord::assistant_snapshot(
                5,
                "prompt-mixed",
                "assistant-text",
                "follow-up assistant",
                false,
            ),
            SessionRecord::turn_terminal(6, "prompt-mixed", "completed"),
        ];

        let messages = transcript_messages(&records, crate::MINIMAL_SYSTEM_PROMPT);
        let tool_call_index = messages
            .iter()
            .position(|message| message["role"] == "assistant" && message["tool_calls"].is_array())
            .expect("必须恢复 assistant tool_calls");
        assert_eq!(messages[tool_call_index]["content"], "same-round text");
        assert_eq!(messages[tool_call_index + 1]["role"], "tool");
        let follow_up = messages
            .iter()
            .skip(tool_call_index + 2)
            .find(|message| message["role"] == "assistant")
            .expect("后续普通 assistant 文本不得被去重误删");
        assert_eq!(follow_up["content"], "follow-up assistant");
        assert!(follow_up.get("tool_calls").is_none() || follow_up["tool_calls"].is_null());
        assert_eq!(
            messages[tool_call_index]["tool_calls"][0]["function"]["arguments"],
            "{}"
        );
    }

    /// Host 注入的产品提示词必须成为模型上下文的第一条 system 消息。
    #[test]
    fn transcript_uses_configured_system_prompt_instead_of_compile_time_default() {
        let records = vec![SessionRecord::user(1, "prompt-product", "hello")];
        let product_prompt = "You are AIMO's music assistant.";
        let messages = transcript_messages(&records, product_prompt);
        assert_eq!(messages[0]["role"], "system");
        assert_eq!(messages[0]["content"], product_prompt);
        assert_ne!(messages[0]["content"], crate::MINIMAL_SYSTEM_PROMPT);
    }

    /// 最新 compact_summary 必须替换被覆盖前缀，并保留最近的 user 回合原文。
    #[test]
    fn transcript_recovery_applies_latest_compact_summary() {
        let records = vec![
            SessionRecord::user(0, "prompt-a", "old user"),
            SessionRecord::assistant_snapshot(
                1,
                "prompt-a",
                "assistant-text",
                "old assistant",
                false,
            ),
            SessionRecord::turn_terminal(2, "prompt-a", "completed"),
            SessionRecord::compact_summary(3, "prompt-b", 2, "kept facts"),
            SessionRecord::user(4, "prompt-b", "new user"),
            SessionRecord::assistant_snapshot(
                5,
                "prompt-b",
                "assistant-text",
                "new assistant",
                false,
            ),
        ];
        let messages = transcript_messages(&records, "system");
        assert_eq!(messages[0]["content"], "system");
        assert_eq!(messages[1]["role"], "user");
        assert!(
            messages[1]["content"]
                .as_str()
                .is_some_and(|text| text.contains("kept facts")),
            "必须注入 compact 摘要: {messages:?}"
        );
        assert_eq!(messages[2]["content"], crate::compact::COMPACT_ACK);
        assert!(
            messages
                .iter()
                .any(|message| message["role"] == "user" && message["content"] == "new user")
        );
        assert!(
            messages.iter().all(|message| {
                message["content"] != "old user" && message["content"] != "old assistant"
            }),
            "被覆盖前缀不得进入模型上下文: {messages:?}"
        );
    }

    /// 同一进程的下一句必须接上真实工具结果，而不是 journal 里的固定摘要。
    #[test]
    fn live_transcript_keeps_tool_payload_for_the_next_prompt() {
        let system_prompt = "system";
        let cached = vec![
            json!({ "role": "system", "content": system_prompt }),
            json!({ "role": "user", "content": "检查乱码" }),
            json!({
                "role": "assistant",
                "content": "先看体检",
                "tool_calls": [{
                    "id": "call-1",
                    "type": "function",
                    "function": { "name": "purelab__get_health_summary", "arguments": "{\"scope\":\"lib\"}" }
                }]
            }),
            json!({
                "role": "tool",
                "tool_call_id": "call-1",
                "content": "{\"groups\":[\"missing_identity\"]}"
            }),
        ];
        let records = vec![
            SessionRecord::user(1, "prompt-a", "检查乱码"),
            SessionRecord::turn_terminal(2, "prompt-a", "completed"),
            SessionRecord::user(3, "prompt-b", "使用中文回答"),
        ];
        let journal = transcript_messages(&records, system_prompt);
        let messages = select_prompt_messages(
            Some(LiveTranscriptView {
                prompt_id: "prompt-a",
                messages: &cached,
            }),
            live_anchor(&records, "prompt-b"),
            system_prompt,
            "使用中文回答",
            journal,
            10_000,
        );
        let tool = messages
            .iter()
            .find(|message| message["role"] == "tool")
            .expect("下一轮必须保留工具结果");
        assert_eq!(tool["content"], "{\"groups\":[\"missing_identity\"]}");
        assert_eq!(
            messages.last().expect("必须有新用户消息")["content"],
            "使用中文回答"
        );
        assert_eq!(
            messages
                .iter()
                .filter(|message| message["role"] == "tool" && message["content"] == MCP_TOOL_RESULT)
                .count(),
            0
        );
    }

    /// 进程重启后没有内存快照，必须退回 journal 摘要。
    #[test]
    fn live_transcript_falls_back_to_journal_without_cache() {
        let records = vec![
            SessionRecord::user(1, "prompt-a", "检查乱码"),
            SessionRecord::turn_terminal(2, "prompt-a", "max_turn_requests"),
            SessionRecord::user(3, "prompt-b", "使用中文回答"),
        ];
        let journal = transcript_messages(&records, "system");
        let messages = select_prompt_messages(
            None,
            live_anchor(&records, "prompt-b"),
            "system",
            "使用中文回答",
            journal.clone(),
            10_000,
        );
        assert_eq!(messages, journal);
    }

    /// 系统提示词变化、锚点不一致或超出压缩阈值时，不得沿用旧快照。
    #[test]
    fn live_transcript_rejects_stale_or_oversized_cache() {
        let cached = vec![
            json!({ "role": "system", "content": "old-system" }),
            json!({ "role": "tool", "tool_call_id": "call-1", "content": "secret-payload" }),
        ];
        let records = vec![
            SessionRecord::user(1, "prompt-a", "旧问题"),
            SessionRecord::turn_terminal(2, "prompt-a", "completed"),
            SessionRecord::user(3, "prompt-b", "新问题"),
        ];
        let journal = transcript_messages(&records, "new-system");
        let mismatched = select_prompt_messages(
            Some(LiveTranscriptView {
                prompt_id: "prompt-a",
                messages: &cached,
            }),
            live_anchor(&records, "prompt-b"),
            "new-system",
            "新问题",
            journal.clone(),
            10_000,
        );
        assert_eq!(mismatched, journal);

        let failed = vec![
            SessionRecord::user(1, "prompt-a", "旧问题"),
            SessionRecord::turn_terminal(2, "prompt-a", "failed"),
            SessionRecord::user(3, "prompt-b", "新问题"),
        ];
        let failed_journal = transcript_messages(&failed, "old-system");
        let rejected = select_prompt_messages(
            Some(LiveTranscriptView {
                prompt_id: "prompt-a",
                messages: &cached,
            }),
            live_anchor(&failed, "prompt-b"),
            "old-system",
            "新问题",
            failed_journal.clone(),
            10_000,
        );
        assert_eq!(rejected, failed_journal);

        let oversized = select_prompt_messages(
            Some(LiveTranscriptView {
                prompt_id: "prompt-a",
                messages: &cached,
            }),
            live_anchor(&records, "prompt-b"),
            "old-system",
            "新问题",
            journal,
            1,
        );
        assert!(
            oversized
                .iter()
                .all(|message| message["content"] != "secret-payload")
        );
    }

    /// 工具回合上限放宽到 16，撞顶时的说明必须进入下一轮。
    #[test]
    fn tool_round_limit_is_16_and_note_survives_continuation() {
        assert_eq!(MAX_TOOL_ROUNDS, 16);
        let records = vec![
            SessionRecord::user(1, "prompt-a", "检查乱码"),
            SessionRecord::assistant_snapshot(
                2,
                "prompt-a",
                "assistant-text",
                TOOL_ROUND_LIMIT_NOTE,
                false,
            ),
            SessionRecord::turn_terminal(3, "prompt-a", "max_turn_requests"),
            SessionRecord::user(4, "prompt-b", "继续"),
        ];
        let cached = vec![
            json!({ "role": "system", "content": "system" }),
            json!({ "role": "assistant", "content": TOOL_ROUND_LIMIT_NOTE }),
        ];
        let messages = select_prompt_messages(
            Some(LiveTranscriptView {
                prompt_id: "prompt-a",
                messages: &cached,
            }),
            live_anchor(&records, "prompt-b"),
            "system",
            "继续",
            transcript_messages(&records, "system"),
            10_000,
        );
        assert!(messages.iter().any(|message| {
            message["role"] == "assistant" && message["content"] == TOOL_ROUND_LIMIT_NOTE
        }));
    }

    /// 模型、压缩和持久化失败日志只能记录稳定错误码，不能回显错误值。
    #[test]
    fn failure_logs_use_stable_error_codes_without_error_values() {
        let source = include_str!("turn_loop.rs");
        let forbidden = ["error", " = %", "error"].concat();
        assert!(
            !source.contains(&forbidden),
            "turn loop 日志不得记录原始 error 字段: {forbidden}"
        );
    }
}
