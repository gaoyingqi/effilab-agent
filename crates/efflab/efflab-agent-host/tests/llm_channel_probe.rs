//! 已提交 Channel 的 `hi` 连通性探测：只使用 committed URL/Key，不接受调用方旁路。

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use anyhow::Result;
use efflab_agent_host::{
    ApprovedMcpSpec, HostApp, LlmChannelConfig, LlmChannelError, LlmChannelManager, LlmSecretSlot,
    ScopeId, SealedSecret, SecretGuard,
};

/// 提供可计数解封行为的产品端口假实现。
struct FakeApp {
    config: Mutex<LlmChannelConfig>,
    unseal_calls: AtomicUsize,
}

impl FakeApp {
    fn byok(base_url: String, model_id: &str, key: &str) -> Self {
        Self {
            config: Mutex::new(LlmChannelConfig::Byok {
                base_url,
                model_id: model_id.to_string(),
                api_key: SealedSecret::new(key.as_bytes().to_vec()),
            }),
            unseal_calls: AtomicUsize::new(0),
        }
    }

    fn unconfigured() -> Self {
        Self {
            config: Mutex::new(LlmChannelConfig::Unconfigured),
            unseal_calls: AtomicUsize::new(0),
        }
    }
}

impl HostApp for FakeApp {
    fn app_id(&self) -> &str {
        "probe-test-app"
    }

    fn persist_llm_channel(&self, cfg: &LlmChannelConfig) -> Result<()> {
        *self.config.lock().expect("测试配置锁不应中毒") = cfg.clone();
        Ok(())
    }

    fn load_llm_channel(&self) -> Result<LlmChannelConfig> {
        Ok(self.config.lock().expect("测试配置锁不应中毒").clone())
    }

    fn seal_secret(&self, plain: &[u8]) -> Result<SealedSecret> {
        Ok(SealedSecret::new(plain.to_vec()))
    }

    fn unseal_secret(&self, sealed: &SealedSecret) -> Result<SecretGuard> {
        self.unseal_calls.fetch_add(1, Ordering::SeqCst);
        Ok(SecretGuard::new(sealed.as_bytes().to_vec()))
    }

    fn seal_llm_secret(&self, slot: LlmSecretSlot, plain: &[u8]) -> Result<SealedSecret> {
        match slot {
            LlmSecretSlot::Byok => self.seal_secret(plain),
            LlmSecretSlot::Relay => Err(anyhow::anyhow!("测试产品未声明 Relay 密封槽")),
        }
    }

    fn unseal_llm_secret(&self, slot: LlmSecretSlot, sealed: &SealedSecret) -> Result<SecretGuard> {
        match slot {
            LlmSecretSlot::Byok => self.unseal_secret(sealed),
            LlmSecretSlot::Relay => Err(anyhow::anyhow!("测试产品未声明 Relay 解封槽")),
        }
    }

    fn mcp_for_scope(&self, _scope: &ScopeId) -> Result<ApprovedMcpSpec> {
        Ok(ApprovedMcpSpec::default())
    }
}

/// 启动一次性本地 Chat Completions 桩，返回 base_url 与收到的请求原文。
fn spawn_chat_stub(
    status_line: &str,
    body: &str,
) -> (String, Arc<Mutex<String>>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("测试必须绑定本机端口");
    let addr = listener.local_addr().expect("测试必须读取监听地址");
    let captured = Arc::new(Mutex::new(String::new()));
    let captured_for_thread = Arc::clone(&captured);
    let status_line = status_line.to_string();
    let body = body.to_string();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("测试必须接受探测连接");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("测试必须设置读超时");
        let mut buf = vec![0_u8; 8192];
        let n = stream.read(&mut buf).unwrap_or(0);
        *captured_for_thread.lock().expect("测试捕获锁不应中毒") =
            String::from_utf8_lossy(&buf[..n]).into_owned();
        let response = format!(
            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes());
    });
    (format!("http://{addr}/v1"), captured, handle)
}

#[test]
fn probe_hi_sends_fixed_prompt_to_committed_channel() {
    let body = r#"{"choices":[{"message":{"content":"hello from probe"}}]}"#;
    let (base_url, captured, handle) = spawn_chat_stub("HTTP/1.1 200 OK", body);
    let app: Arc<dyn HostApp> = Arc::new(FakeApp::byok(base_url, "gpt-test", "probe-secret"));
    let manager = LlmChannelManager::new(app, false).expect("已配置 Channel 必须可加载");

    let result = manager.probe_hi().expect("探测必须成功");
    assert_eq!(result.excerpt, "hello from probe");

    handle.join().expect("桩线程必须结束");
    let request = captured.lock().expect("测试捕获锁不应中毒").clone();
    let request_lower = request.to_ascii_lowercase();
    assert!(request.contains("POST /v1/chat/completions"), "{request}");
    assert!(
        request_lower.contains("authorization: bearer probe-secret"),
        "{request}"
    );
    assert!(request.contains("\"content\":\"hi\""), "{request}");
    assert!(request.contains("\"model\":\"gpt-test\""), "{request}");
}

#[test]
fn probe_hi_rejects_unauthorized_without_leaking_upstream_body() {
    let (base_url, _, handle) = spawn_chat_stub("HTTP/1.1 401 Unauthorized", r#"{"error":"nope"}"#);
    let app: Arc<dyn HostApp> = Arc::new(FakeApp::byok(base_url, "gpt-test", "probe-secret"));
    let manager = LlmChannelManager::new(app, false).expect("已配置 Channel 必须可加载");

    let error = manager.probe_hi().expect_err("401 必须映射为鉴权失败");
    assert_eq!(error, LlmChannelError::ProbeUnauthorized);
    assert_eq!(error.as_kit_error().code, "probe_unauthorized");
    assert!(!error.as_kit_error().message.contains("nope"));
    handle.join().expect("桩线程必须结束");
}

#[test]
fn probe_hi_unconfigured_does_not_unseal() {
    let app = Arc::new(FakeApp::unconfigured());
    let as_dyn: Arc<dyn HostApp> = app.clone();
    let manager = LlmChannelManager::new(as_dyn, false).expect("未配置 Channel 必须可加载");
    let error = manager.probe_hi().expect_err("未配置必须失败");
    assert_eq!(error, LlmChannelError::Unconfigured);
    assert_eq!(app.unseal_calls.load(Ordering::SeqCst), 0);
}
