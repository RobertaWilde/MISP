# Intelligence Confidence Decay

零第三方依赖、可被告警流程直接调用的 IOC 情报置信度衰减组件。它把新情报、旧情报、冲突情报和缺失时间情报纳入同一条确定性计算路径，并对未来时间戳、负有效期、伪造来源和畸形输入做可观测拒绝。

运行环境：Python 3.10+。

## 快速接入

```python
from intelligence_confidence import ConfidenceDecayEngine, DecayConfig, SourceTrust

engine = ConfidenceDecayEngine(
    config=DecayConfig(
        lifetime_days=365.0,
        decay_speed=1.0,
        alert_threshold=0.5,
        cache_max_entries=4096,
    ),
    sources={
        "misp-feed-a": SourceTrust(trust=0.90, verified=True, enabled=True),
        "internal-enrichment": 0.95,
    },
)

result = engine.evaluate(alert_event, now=current_epoch_seconds)

if not result.accepted:
    audit_rejection(result.rejection_code, result.rejection_reason)
elif result.conflict and result.alert:
    route_to_analyst_review(result)
elif result.alert:
    create_alert(result.confidence, result)
else:
    suppress_as_noise(result)
```

长驻告警 worker 应复用同一个 `ConfidenceDecayEngine`，以复用有界缓存和线程安全统计。批处理使用 `engine.evaluate_many(events, now=now)`；同一 IOC 的多条冲突报告使用 `engine.evaluate_ioc(ioc_key, reports, now=now)`，或在单条记录中传入 `reports` 列表。

## 命令行调用

告警流程也可以通过 JSON stdin/stdout 或文件调用，便于 Python、PHP、Shell、SOAR 节点集成：

```bash
python3 -m intelligence_confidence.cli \
  --input examples/intelligence_confidence/sample_iocs.json \
  --now 2026-12-10T00:00:00Z \
  --sources-json '{"official-feed": 0.95, "src-a": 0.9, "src-b": 0.9}' \
  --pretty

cat event.json | python3 -m intelligence_confidence.cli
```

CLI 退出码：`0` 表示处理完成（包含被拒绝记录），`2` 表示输入 JSON/参数错误，`3` 表示传入 `--fail-on-rejection` 且存在被拒绝情报。标准输出包含每条结果、拒绝列表和引擎统计。

## 统一置信度模型

所有单条情报都经过相同步骤：

1. 归一化 IOC、置信度、来源和时间字段。
2. 置信度支持 `0..1`、`0..100`、百分数字符串和 `critical/high/medium/low` 标签。
3. 来源信任度只来自引擎注册的 `sources` 策略；载荷中的 `source_trust` 默认不能提升注册表信任度。
4. 时间统一转换为 UTC epoch 秒；支持 Unix 秒/毫秒/微秒、ISO-8601、`Z` 和常见日期格式。
5. 使用与 MISP `DecayingModelsFormulas/Polynomial.php` 兼容的多项式衰减：

```text
factor = max(0, 1 - (age_seconds / lifetime_seconds) ** (1 / decay_speed))
confidence = round(clamp(base_confidence * source_trust * factor), 12)
```

默认 `lifetime_days=365`、`decay_speed=1.0`，因此三年前且生命周期为 365 天的 IOC 置信度为 `0`，不会继续进入高优先级告警。需要沿用 MISP 模型参数时可直接映射：

```python
config = DecayConfig.from_misp_parameters({
    "lifetime": 30,
    "decay_speed": 0.3,
    "threshold": 30,
})
```

四类情报的处理一致性如下：

| 情报类型 | 统一行为 | 默认结果 |
| --- | --- | --- |
| 新情报 | 使用实际年龄进入同一多项式曲线 | 1 小时、基础置信度 0.95、来源信任 0.95 时约为 `0.9021`，判定 high/critical |
| 旧情报 | 年龄达到生命周期后曲线因子归零 | 三年前、365 天生命周期返回 `confidence=0`、`action=suppress` |
| 冲突情报 | 每条报告先独立衰减，再按极性和权重做确定性加权聚合；正负证据同时存在时标记 `conflict` 并施加冲突折减 | 等高置信恶意/误报报告抵消为 `0`，转抑制或人工复核 |
| 缺失时间 | 不允许静默当作“刚发布”；使用可配置的保守年龄 `missing_time_age_days=180` 进入同一公式 | 来源信任 0.9 时约为 `0.4562`，低于默认告警阈值 |

冲突聚合使用报告自身的当前衰减置信度作为强度，使用 `verdict/disposition/status` 和 `false_positive/revoked/malicious/confirmed` 等字段识别极性。该算法不依赖随机数、字典遍历顺序或线程调度，固定输入和固定 `now` 下结果完全一致。

## 安全输入与可观测拒绝

组件不会因为单条恶意或畸形情报中断整批处理。拒绝结果仍为结构化 `ConfidenceResult`：

```json
{
  "accepted": false,
  "ioc_key": "future.example",
  "confidence": 0.0,
  "action": "reject",
  "rejection_code": "future_timestamp",
  "rejection_reason": "Observation timestamp is in the future."
}
```

| `rejection_code` | 触发条件 |
| --- | --- |
| `future_timestamp` | 观察时间晚于 `now + future_tolerance_seconds`；默认容差为 0 |
| `invalid_validity_period` | 负有效期、无法解析的有效期、零以下派生有效期或过期时间早于观察时间 |
| `forged_source` | 来源认证标志为假，或可选 `source_verifier` 返回 False |
| `source_verifier_error` | 来源验证回调抛出异常；异常被隔离并记录 |
| `unknown_source` | `require_registered_sources=True` 时来源不在注册表 |
| `missing_source` / `missing_ioc` | 严格模式缺少来源，或记录缺少 IOC 值 |
| `source_disabled` / `unverified_source` | 注册表来源被禁用或未验证 |
| `invalid_timestamp` / `invalid_confidence` / `invalid_report_weight` | 字段无法解析或超出合法范围 |
| `all_reports_rejected` | 冲突分组中的全部报告均被拒绝，`rejection_details` 保留子拒绝原因 |
| `internal_evaluation_error` | 未预期异常的兜底拒绝码 |

除返回值外，引擎维护有界拒绝事件队列 `rejection_log()`、线程安全统计 `stats()`，并支持传入 `audit_sink=Callable[[Rejection], None]` 接入 SIEM/审计总线。库日志使用 `logging.getLogger("intelligence_confidence")`。

未来时间戳在 `future_tolerance_seconds` 内会被钳制为当前时间并添加 `future_timestamp_within_tolerance_clamped` 警告；超过容差则拒绝。负有效期不会触发除零或负数衰减。

## 缓存硬上限与并发

- `DecayConfig.cache_max_entries` 是缓存条目数硬上限，默认 `4096`；设为 `0` 关闭缓存。
- 缓存使用 `OrderedDict` + 锁实现 LRU；写入后若超过上限立即淘汰最旧条目，`cache_size()` 永远不会超过配置值。
- 缓存键包含配置指纹、时间桶和归一化输入指纹；默认 `cache_time_resolution_seconds=1`，同一秒内的重复评估复用结果。
- `ConfidenceResult` 为 frozen dataclass，不向调用方暴露可变内部状态。
- 1000 个线程通过 barrier 同时评估，测试断言每个 IOC 的置信度、动作和告警标志一致，并与独立顺序引擎结果逐字段相等；另有 1000 个唯一键并发淘汰测试验证缓存上限。

## 性能门禁

核心衰减计算直接对照仓库现有 MISP Polynomial 公式的 Python 移植。基准命令：

```bash
python3 -m intelligence_confidence.benchmark --check --concurrency-check
```

`--check` 以 `CORE_RATIO <= 1.05` 作为退出码门禁；`--concurrency-check` 执行 1000 线程稳定性检查。完整验证日志保存在 `artifacts/confidence-decay-checks/benchmark.log`。

完整 `engine.evaluate()` 还包含字段别名归一化、安全校验、来源策略、统计、缓存和不可变结果构造；基准输出中的 `PIPELINE_RATIO` 是完整包装器相对极简裸公式的诊断吞吐，不作为公式计算开销门禁。告警热路径的受控 1.05 对照是 `CORE_RATIO`。

一键运行语法编译、24 个 unittest、性能/并发基准和样例断言：

```bash
bash tools/verify_intelligence_confidence.sh
```

## 交付文件

- `confidence_decay.py`：仓库根级兼容入口，可直接 `from confidence_decay import ConfidenceDecayEngine`。
- `intelligence_confidence/decay.py`：配置、数据模型、时间/置信度解析、来源策略、冲突聚合、有界缓存和引擎。
- `intelligence_confidence/cli.py` 与 `intelligence_confidence/__main__.py`：JSON 命令行入口。
- `intelligence_confidence/benchmark.py`：1.05 倍性能门禁与并发检查。
- `tests/test_intelligence_confidence_decay.py`：四类情报、恶意输入、缓存、并发和 CLI 测试。
- `examples/intelligence_confidence/sample_iocs.json`：覆盖全部要求场景的样例输入。
- `examples/intelligence_confidence/alert_hook_example.py`：告警路由最小示例。
- `tools/verify_intelligence_confidence.sh`：可重复的本地验收脚本。
- `artifacts/confidence-decay-checks/`：最近一次测试、基准、CLI 和示例输出日志。
