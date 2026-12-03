//! Geth-compatible JavaScript tracers on Boa (`debug_traceTransaction`, `debug_traceCall`,
//! raw-block `debug_traceBlock`, `debug_traceSequence`, and a JS sub-tracer inside `muxTracer`).
//!
//! Behind the `js-tracer` feature so default and validator builds do not link `boa_engine`.
//! The bundled `opcountTracer` and the test-only 4byte tracer are written here from
//! the documented output formats (no third-party JS is included). JS `db` reads go to the live
//! journal for the duration of each hook, via a scoped TLS slot (no account/slot snapshot).

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use alloy_primitives::{Address, Bytes, B256, U256};
use boa_engine::object::builtins::JsArray;
use boa_engine::object::{FunctionObjectBuilder, ObjectInitializer};
use boa_engine::property::Attribute;
use boa_engine::vm::RuntimeLimits;
use boa_engine::{
    js_string, Context, JsArgs, JsBigInt, JsError, JsNativeError, JsObject, JsResult, JsString,
    JsValue, NativeFunction, Script, Source,
};
use scoped_tls_hkt::scoped_thread_local;
use serde_json::Value;
use std::cell::RefCell;
use xone_executor::live::{EnterFrame, ExitFrame, LiveDb, LiveHooks, LiveTxOutcome, StepLog};

// Lives only for the duration of a hook. The journal is not 'static; the HKT form holds a
// short-lived `RefCell` over `&mut dyn LiveDb` (shared form, so no `static mut` declaration).
// Unsafe pointer storage stays inside scoped-tls-hkt.
scoped_thread_local!(static CURRENT_DB: for<'a> &'a RefCell<dyn LiveDb + 'a>);
// Set for the life of one debug_trace* request so every hook can see cancel.
scoped_thread_local!(static CURRENT_CANCEL: AtomicBool);

/// Sized wrapper so the reborrowed `&mut dyn LiveDb` can sit in a `RefCell` and unsize with it.
struct Reborrow<'a>(&'a mut dyn LiveDb);

impl LiveDb for Reborrow<'_> {
    fn balance(&mut self, a: Address) -> U256 {
        self.0.balance(a)
    }
    fn nonce(&mut self, a: Address) -> u64 {
        self.0.nonce(a)
    }
    fn code(&mut self, a: Address) -> Bytes {
        self.0.code(a)
    }
    fn state(&mut self, a: Address, slot: B256) -> B256 {
        self.0.state(a, slot)
    }
    fn exists(&mut self, a: Address) -> bool {
        self.0.exists(a)
    }
}

fn with_live_db<R>(db: &mut dyn LiveDb, f: impl FnOnce() -> R) -> R {
    let cell = RefCell::new(Reborrow(db));
    CURRENT_DB.set(&cell, f)
}

fn live_db<R>(f: impl FnOnce(&mut dyn LiveDb) -> R) -> JsResult<R> {
    if !CURRENT_DB.is_set() {
        return Err(typ("db is not available"));
    }
    CURRENT_DB
        .with(|cell| cell.try_borrow_mut().map(|mut db| f(&mut *db)))
        .map_err(|_| typ("db is busy"))
}

/// `opcountTracer`, written from its documented behaviour: the result is the number of opcodes
/// the transaction executed (one per `step`, every call depth included).
pub const OPCOUNT_TRACER: &str = r#"{
    executed: 0,
    step: function(log, db) { this.executed += 1; },
    fault: function(log, db) {},
    result: function(ctx, db) { return this.executed; }
}"#;

/// A JS tracer with the documented `4byteTracer` output: an object mapping
/// `"0x<4-byte selector>-<calldata size minus 4>"` to the number of times it was called, over the
/// top-level call and every CALL, CALLCODE, DELEGATECALL and STATICCALL frame whose input has at
/// least 4 bytes; creations and calls to precompiles are not counted. Written here from that
/// description on the frame API (`enter`), for tests against the native 4byte path.
pub const FOURBYTE_TRACER: &str = r#"{
    selectors: {},
    firstFrame: null,
    tally: function(kind, target, data) {
        var counted = { CALL: true, CALLCODE: true, DELEGATECALL: true, STATICCALL: true };
        if (!counted[kind] || data.length < 4) { return; }
        if (target !== null && target !== undefined && isPrecompiled(target)) { return; }
        var id = toHex(data.slice(0, 4)) + "-" + (data.length - 4);
        this.selectors[id] = (this.selectors[id] || 0) + 1;
    },
    enter: function(frame) {
        if (this.firstFrame === null) {
            this.firstFrame = { kind: frame.getType(), sender: toHex(frame.getFrom()) };
        }
        this.tally(frame.getType(), frame.getTo(), frame.getInput());
    },
    exit: function(res) {},
    step: function(log, db) {},
    fault: function(log, db) {},
    result: function(ctx, db) {
        // Some hosts report the top-level frame through enter(), some do not: count it once.
        var f = this.firstFrame;
        var topEntered = f !== null && f.kind === ctx.type && f.sender === toHex(ctx.from);
        if (!topEntered) { this.tally(ctx.type, ctx.to, ctx.input); }
        return this.selectors;
    }
}"#;

const ATTR: Attribute = Attribute::from_bits_truncate(
    Attribute::WRITABLE.bits() | Attribute::ENUMERABLE.bits() | Attribute::CONFIGURABLE.bits(),
);

const DEFAULT_BUDGET: u64 = 10_000_000;

/// Finite Boa loop bound. The engine default is `u64::MAX`, so a tight `while
/// (true)` in `setup`, `result` or the tracer source would never return.
const LOOP_ITERATION_LIMIT: u64 = 1_000_000;
const RECURSION_LIMIT: usize = 512;
const STACK_SIZE_LIMIT: usize = 10 * 1024;

/// Run `f` with the request cancel flag visible to every tracer hook.
pub fn with_request_cancel<R>(cancel: &AtomicBool, f: impl FnOnce() -> R) -> R {
    CURRENT_CANCEL.set(cancel, f)
}

fn request_cancelled() -> bool {
    CURRENT_CANCEL.is_set() && CURRENT_CANCEL.with(|c| c.load(Ordering::Relaxed))
}

fn stop_if_done(deadline: Option<Instant>) -> Result<(), String> {
    if request_cancelled() {
        return Err("request cancelled".to_owned());
    }
    if deadline.is_some_and(|d| Instant::now() > d) {
        return Err("JS tracer timed out".to_owned());
    }
    Ok(())
}

/// Boa "clock cycles" between deadline and cancel checks while tracer JS runs.
const YIELD_COST: u32 = 10_000;

/// Drives `fut` (a budgeted Boa evaluation) and checks the deadline and the request cancel flag
/// each time it yields. Boa 0.20 has no interrupt hook and its loop limit is per call frame, so
/// this is what stops a long hook body, or a loop in a JS function the hook calls, mid-run.
/// On expiry the evaluation is dropped mid-run: the context is left with stale frames, so the
/// tracer must not be used again (every later hook fails at `stop_if_done` first).
fn run_budgeted(
    deadline: Option<Instant>,
    fut: impl std::future::Future<Output = JsResult<JsValue>>,
) -> Result<JsValue, String> {
    let mut fut = std::pin::pin!(fut);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    loop {
        if let std::task::Poll::Ready(r) = fut.as_mut().poll(&mut cx) {
            return r.map_err(js_err);
        }
        stop_if_done(deadline)?;
    }
}

/// Calls tracer methods through one compiled script, so the call runs on Boa's budgeted loop
/// (see [`run_budgeted`]) rather than the unbudgeted `JsObject::call`.
struct HookCall {
    script: Script,
    slot: JsObject,
}

impl HookCall {
    const SLOT: &'static str = "__xoneCall";

    fn new(ctx: &mut Context) -> Result<Self, String> {
        let slot = JsObject::with_null_proto();
        ctx.register_global_property(JsString::from(Self::SLOT), slot.clone(), Attribute::empty())
            .map_err(js_err)?;
        let src = "__xoneCall.t[__xoneCall.n](__xoneCall.a, __xoneCall.b)";
        let script = Script::parse(Source::from_bytes(src), None, ctx).map_err(js_err)?;
        Ok(Self { script, slot })
    }

    /// `this[name](args[0], args[1])`; tracer hooks take at most two arguments.
    fn call(
        &self,
        ctx: &mut Context,
        this: &JsObject,
        name: &str,
        args: &[JsValue],
        deadline: Option<Instant>,
    ) -> Result<JsValue, String> {
        let arg = |i: usize| args.get(i).cloned().unwrap_or_else(JsValue::undefined);
        for (k, v) in [
            ("t", JsValue::from(this.clone())),
            ("n", JsValue::from(JsString::from(name))),
            ("a", arg(0)),
            ("b", arg(1)),
        ] {
            self.slot
                .set(JsString::from(k), v, false, ctx)
                .map_err(js_err)?;
        }
        run_budgeted(
            deadline,
            self.script.evaluate_async_with_budget(ctx, YIELD_COST),
        )
    }
}

/// Evaluates tracer source on the budgeted loop.
fn eval_budgeted(
    ctx: &mut Context,
    src: &str,
    deadline: Option<Instant>,
) -> Result<JsValue, String> {
    let script = Script::parse(Source::from_bytes(src.as_bytes()), None, ctx).map_err(js_err)?;
    run_budgeted(deadline, script.evaluate_async_with_budget(ctx, YIELD_COST))
}

fn apply_runtime_limits(ctx: &mut Context) {
    let mut limits = RuntimeLimits::default();
    limits.set_loop_iteration_limit(LOOP_ITERATION_LIMIT);
    limits.set_recursion_limit(RECURSION_LIMIT);
    limits.set_stack_size_limit(STACK_SIZE_LIMIT);
    ctx.set_runtime_limits(limits);
}

/// Limits that apply to one `debug_trace*` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsLimits {
    pub budget: u64,
    pub deadline: Option<Instant>,
}

impl Default for JsLimits {
    fn default() -> Self {
        Self {
            budget: DEFAULT_BUDGET,
            deadline: Some(Instant::now() + std::time::Duration::from_secs(5)),
        }
    }
}

impl JsLimits {
    pub fn new(budget: u64, deadline: Option<Instant>) -> Self {
        Self { budget, deadline }
    }
}

/// A Boa-backed geth JS tracer.
pub struct JsTracer {
    source: String,
    config: Option<String>,
    precompiles: BTreeSet<Address>,
    limits: JsLimits,
    ctx: Context,
    hook: HookCall,
    obj: JsObject,
    has_enter: bool,
}

impl JsTracer {
    pub fn new(
        source: &str,
        config: Option<&str>,
        precompiles: BTreeSet<Address>,
        limits: JsLimits,
    ) -> Result<Self, String> {
        let mut ctx = Context::default();
        apply_runtime_limits(&mut ctx);
        install_helpers(&mut ctx, &precompiles)?;
        let hook = HookCall::new(&mut ctx)?;
        let obj = eval_tracer(&mut ctx, &hook, source, config, limits.deadline)?;
        let has_enter = is_fn(&obj, "enter", &mut ctx)?;
        Ok(Self {
            source: source.to_owned(),
            config: config.map(str::to_owned),
            precompiles,
            limits,
            ctx,
            hook,
            obj,
            has_enter,
        })
    }

    pub fn opcount(precompiles: BTreeSet<Address>, limits: JsLimits) -> Result<Self, String> {
        Self::new(OPCOUNT_TRACER, None, precompiles, limits)
    }

    pub fn limits(&self) -> JsLimits {
        self.limits
    }

    fn call_method(&mut self, name: &str, args: &[JsValue]) -> Result<JsValue, String> {
        stop_if_done(self.limits.deadline)?;
        let f = self
            .obj
            .get(JsString::from(name), &mut self.ctx)
            .map_err(js_err)?;
        if f.is_undefined() || f.is_null() {
            return Ok(JsValue::undefined());
        }
        if !f.is_callable() {
            return Err(format!("tracer.{name} is not a function"));
        }
        self.hook
            .call(&mut self.ctx, &self.obj, name, args, self.limits.deadline)
    }
}

impl LiveHooks for JsTracer {
    fn has_enter(&self) -> bool {
        self.has_enter
    }

    fn step(&mut self, log: &StepLog, db: &mut dyn LiveDb) -> Result<(), String> {
        stop_if_done(self.limits.deadline)?;
        with_live_db(db, || {
            let log_v = log_object(log, &mut self.ctx)?;
            let db_v = db_object(&mut self.ctx)?;
            self.call_method("step", &[log_v, db_v])?;
            Ok(())
        })
    }

    fn fault(&mut self, log: &StepLog, db: &mut dyn LiveDb) -> Result<(), String> {
        with_live_db(db, || {
            let log_v = log_object(log, &mut self.ctx)?;
            let db_v = db_object(&mut self.ctx)?;
            self.call_method("fault", &[log_v, db_v])?;
            Ok(())
        })
    }

    fn enter(&mut self, frame: &EnterFrame) -> Result<(), String> {
        let v = enter_object(frame, &mut self.ctx)?;
        self.call_method("enter", &[v])?;
        Ok(())
    }

    fn exit(&mut self, frame: &ExitFrame) -> Result<(), String> {
        let v = exit_object(frame, &mut self.ctx)?;
        self.call_method("exit", &[v])?;
        Ok(())
    }

    fn finish(&mut self, outcome: &LiveTxOutcome, db: &mut dyn LiveDb) -> Result<Value, String> {
        with_live_db(db, || {
            let ctx_v = ctx_object(outcome, &mut self.ctx)?;
            let db_v = db_object(&mut self.ctx)?;
            let v = self.call_method("result", &[ctx_v, db_v])?;
            v.to_json(&mut self.ctx).map_err(js_err)
        })
    }

    fn reset(&mut self) -> Result<(), String> {
        stop_if_done(self.limits.deadline)?;
        install_helpers(&mut self.ctx, &self.precompiles)?;
        self.obj = eval_tracer(
            &mut self.ctx,
            &self.hook,
            &self.source,
            self.config.as_deref(),
            self.limits.deadline,
        )?;
        self.has_enter = is_fn(&self.obj, "enter", &mut self.ctx)?;
        Ok(())
    }
}

fn eval_tracer(
    ctx: &mut Context,
    hook: &HookCall,
    source: &str,
    config: Option<&str>,
    deadline: Option<Instant>,
) -> Result<JsObject, String> {
    stop_if_done(deadline)?;
    let value = eval_budgeted(ctx, &wrap_source(source), deadline)?;
    let obj = value
        .as_object()
        .cloned()
        .ok_or_else(|| "JS tracer must evaluate to an object".to_owned())?;
    if is_fn(&obj, "setup", ctx)? {
        let cfg = JsValue::from(JsString::from(config.unwrap_or("{}")));
        hook.call(ctx, &obj, "setup", &[cfg], deadline)?;
    }
    if !is_fn(&obj, "result", ctx)? {
        return Err("JS tracer must define result()".to_owned());
    }
    Ok(obj)
}

/// A program that starts with `{` is a block unless it is wrapped as an expression.
pub fn wrap_source(source: &str) -> String {
    let t = source.trim();
    if t.starts_with('{') {
        format!("({t})")
    } else {
        t.to_owned()
    }
}

fn is_fn(obj: &JsObject, name: &str, ctx: &mut Context) -> Result<bool, String> {
    let v = obj.get(JsString::from(name), ctx).map_err(js_err)?;
    Ok(v.is_callable())
}

fn js_err(e: JsError) -> String {
    e.to_string()
}

fn type_err(msg: String) -> JsError {
    JsNativeError::typ().with_message(msg).into()
}

fn typ(msg: &'static str) -> JsError {
    JsNativeError::typ().with_message(msg).into()
}

fn install_helpers(ctx: &mut Context, pre: &BTreeSet<Address>) -> Result<(), String> {
    let pre_vals: Vec<JsValue> = pre.iter().map(|a| bytes_array(a.as_slice(), ctx)).collect();
    let pre_arr = JsArray::from_iter(pre_vals, ctx);
    ctx.global_object()
        .set(js_string!("_xonePre"), pre_arr, false, ctx)
        .map_err(js_err)?;
    set_fn(
        ctx,
        "toHex",
        1,
        NativeFunction::from_copy_closure(js_to_hex),
    )?;
    set_fn(
        ctx,
        "toWord",
        1,
        NativeFunction::from_copy_closure(js_to_word),
    )?;
    set_fn(
        ctx,
        "toAddress",
        1,
        NativeFunction::from_copy_closure(js_to_address),
    )?;
    set_fn(
        ctx,
        "toBig",
        1,
        NativeFunction::from_copy_closure(js_to_big),
    )?;
    set_fn(
        ctx,
        "toInteger",
        1,
        NativeFunction::from_copy_closure(js_to_big),
    )?;
    set_fn(
        ctx,
        "fromHex",
        1,
        NativeFunction::from_copy_closure(js_from_hex),
    )?;
    set_fn(ctx, "slice", 3, NativeFunction::from_copy_closure(js_slice))?;
    set_fn(
        ctx,
        "isPrecompiled",
        1,
        NativeFunction::from_copy_closure(js_is_precompiled),
    )?;
    Ok(())
}

fn set_fn(
    ctx: &mut Context,
    name: &'static str,
    len: usize,
    f: NativeFunction,
) -> Result<(), String> {
    let fun = FunctionObjectBuilder::new(ctx.realm(), f)
        .name(name)
        .length(len)
        .constructor(false)
        .build();
    ctx.global_object()
        .set(JsString::from(name), fun, false, ctx)
        .map_err(js_err)?;
    Ok(())
}

fn bytes_array(bytes: &[u8], ctx: &mut Context) -> JsValue {
    let arr = JsArray::from_iter(bytes.iter().copied().map(JsValue::from), ctx);
    let obj: JsObject = arr.clone().into();
    let fun = FunctionObjectBuilder::new(
        ctx.realm(),
        NativeFunction::from_copy_closure(js_bytes_slice),
    )
    .name("slice")
    .length(2)
    .constructor(false)
    .build();
    let _ = obj.set(js_string!("slice"), fun, false, ctx);
    arr.into()
}

fn js_bytes_slice(this: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let bytes = value_to_bytes(this, ctx)?;
    let start = args.get_or_undefined(0).to_u32(ctx)? as usize;
    let end = if args.get_or_undefined(1).is_undefined() {
        bytes.len()
    } else {
        args.get_or_undefined(1).to_u32(ctx)? as usize
    };
    if start > end || end > bytes.len() {
        return Err(typ("slice out of bounds"));
    }
    Ok(bytes_array(&bytes[start..end], ctx))
}

fn value_to_bytes(v: &JsValue, ctx: &mut Context) -> JsResult<Vec<u8>> {
    if v.is_undefined() || v.is_null() {
        return Ok(Vec::new());
    }
    if let Some(s) = v.as_string() {
        return decode_hex(&s.to_std_string_escaped()).map_err(type_err);
    }
    if let Some(b) = v.as_bigint() {
        return decode_hex(&b.to_string_radix(16)).map_err(type_err);
    }
    if let Some(obj) = v.as_object() {
        if let Ok(inner) = obj.get(js_string!("_v"), ctx) {
            if !inner.is_undefined() {
                return value_to_bytes(&inner, ctx);
            }
        }
        if let Ok(len_v) = obj.get(js_string!("length"), ctx) {
            if !len_v.is_undefined() {
                let len = len_v.to_u32(ctx)? as usize;
                let mut out = Vec::with_capacity(len);
                for i in 0..len {
                    out.push(obj.get(i, ctx)?.to_u32(ctx)? as u8);
                }
                return Ok(out);
            }
        }
    }
    let s = v.to_string(ctx)?.to_std_string_escaped();
    decode_hex(&s).map_err(type_err)
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let t = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    if t.is_empty() {
        return Ok(Vec::new());
    }
    let t = if t.len() % 2 == 1 {
        format!("0{t}")
    } else {
        t.to_owned()
    };
    alloy_primitives::hex::decode(&t).map_err(|e| e.to_string())
}

fn js_to_hex(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let bytes = value_to_bytes(args.get_or_undefined(0), ctx)?;
    Ok(JsValue::from(JsString::from(format!(
        "0x{}",
        alloy_primitives::hex::encode(bytes)
    ))))
}

fn js_from_hex(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    Ok(bytes_array(
        &value_to_bytes(args.get_or_undefined(0), ctx)?,
        ctx,
    ))
}

fn js_to_word(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let mut word = [0u8; 32];
    let bytes = value_to_bytes(args.get_or_undefined(0), ctx)?;
    if bytes.len() >= 32 {
        word.copy_from_slice(&bytes[bytes.len() - 32..]);
    } else {
        word[32 - bytes.len()..].copy_from_slice(&bytes);
    }
    Ok(bytes_array(&word, ctx))
}

fn js_to_address(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let mut addr = [0u8; 20];
    let bytes = value_to_bytes(args.get_or_undefined(0), ctx)?;
    if bytes.len() >= 20 {
        addr.copy_from_slice(&bytes[bytes.len() - 20..]);
    } else {
        addr[20 - bytes.len()..].copy_from_slice(&bytes);
    }
    Ok(bytes_array(&addr, ctx))
}

fn js_to_big(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let v = args.get_or_undefined(0);
    if let Some(b) = v.as_bigint() {
        return Ok(JsValue::from(b.clone()));
    }
    let s = v.to_string(ctx)?.to_std_string_escaped();
    let trimmed = s.trim();
    let bi = if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        JsBigInt::from_string_radix(hex, 16)
    } else {
        JsBigInt::from_string(trimmed)
    }
    .ok_or_else(|| typ("cannot convert to BigInt"))?;
    Ok(JsValue::from(bi))
}

fn js_slice(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let bytes = value_to_bytes(args.get_or_undefined(0), ctx)?;
    let start = args.get_or_undefined(1).to_u32(ctx)? as usize;
    let end = args.get_or_undefined(2).to_u32(ctx)? as usize;
    if start > end || end > bytes.len() {
        return Err(typ("slice out of bounds"));
    }
    Ok(bytes_array(&bytes[start..end], ctx))
}

fn js_is_precompiled(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let want = value_to_bytes(args.get_or_undefined(0), ctx)?;
    let pre = ctx.global_object().get(js_string!("_xonePre"), ctx)?;
    let Some(obj) = pre.as_object() else {
        return Ok(JsValue::from(false));
    };
    let len = obj.get(js_string!("length"), ctx)?.to_u32(ctx)? as usize;
    for i in 0..len {
        if value_to_bytes(&obj.get(i, ctx)?, ctx)? == want {
            return Ok(JsValue::from(true));
        }
    }
    Ok(JsValue::from(false))
}

fn u256_js(v: U256, ctx: &mut Context) -> JsResult<JsValue> {
    let bi =
        JsBigInt::from_string_radix(&format!("{v:x}"), 16).ok_or_else(|| typ("invalid integer"))?;
    let bi_v = JsValue::from(bi);
    let mut obj = ObjectInitializer::new(ctx);
    obj.property(js_string!("_v"), bi_v, ATTR);
    obj.function(
        NativeFunction::from_copy_closure(|this, args, ctx| {
            let bi = this
                .as_object()
                .ok_or_else(|| typ("toString"))?
                .get(js_string!("_v"), ctx)?;
            let radix = if args.get_or_undefined(0).is_undefined() {
                10
            } else {
                args.get_or_undefined(0).to_u32(ctx)?
            };
            let Some(b) = bi.as_bigint() else {
                return Ok(JsValue::from(bi.to_string(ctx)?));
            };
            let s = b.to_string_radix(radix);
            Ok(JsValue::from(JsString::from(s)))
        }),
        js_string!("toString"),
        1,
    );
    obj.function(
        NativeFunction::from_copy_closure(|this, _, ctx| {
            this.as_object()
                .ok_or_else(|| typ("valueOf"))?
                .get(js_string!("_v"), ctx)
        }),
        js_string!("valueOf"),
        0,
    );
    Ok(obj.build().into())
}

fn log_object(log: &StepLog, ctx: &mut Context) -> Result<JsValue, String> {
    let op = {
        let name = JsValue::from(JsString::from(log.op_name()));
        let n = JsValue::from(f64::from(log.op));
        let is_push = (0x60..=0x7f).contains(&log.op);
        let mut op = ObjectInitializer::new(ctx);
        op.property(js_string!("_name"), name, ATTR);
        op.property(js_string!("_n"), n, ATTR);
        op.function(
            NativeFunction::from_copy_closure(|this, _, ctx| {
                this.as_object()
                    .ok_or_else(|| typ("toString"))?
                    .get(js_string!("_name"), ctx)
            }),
            js_string!("toString"),
            0,
        );
        op.function(
            NativeFunction::from_copy_closure(|this, _, ctx| {
                this.as_object()
                    .ok_or_else(|| typ("toNumber"))?
                    .get(js_string!("_n"), ctx)
            }),
            js_string!("toNumber"),
            0,
        );
        op.function(
            NativeFunction::from_copy_closure(move |_, _, _| Ok(JsValue::from(is_push))),
            js_string!("isPush"),
            0,
        );
        op.build()
    };

    let items = JsArray::new(ctx);
    for v in &log.stack {
        let j = u256_js(*v, ctx).map_err(js_err)?;
        items.push(j, ctx).map_err(js_err)?;
    }
    let items_v: JsValue = items.into();
    let stack = {
        let mut stack = ObjectInitializer::new(ctx);
        stack.property(js_string!("_items"), items_v, ATTR);
        stack.property(
            js_string!("length"),
            JsValue::from(log.stack.len() as f64),
            ATTR,
        );
        stack.function(
            NativeFunction::from_copy_closure(|this, args, ctx| {
                let obj = this.as_object().ok_or_else(|| typ("peek"))?;
                let items = obj.get(js_string!("_items"), ctx)?;
                let arr = items.as_object().ok_or_else(|| typ("stack"))?;
                let len = arr.get(js_string!("length"), ctx)?.to_u32(ctx)?;
                let n = args.get_or_undefined(0).to_u32(ctx)?;
                if n >= len {
                    return Err(typ("stack peek out of bounds"));
                }
                arr.get(len - 1 - n, ctx)
            }),
            js_string!("peek"),
            1,
        );
        stack.build()
    };

    let memory = bytes_array(&log.memory, ctx);
    let addr = bytes_array(log.address.as_slice(), ctx);
    let caller = bytes_array(log.caller.as_slice(), ctx);
    let value = u256_js(log.value, ctx).map_err(js_err)?;
    let input = bytes_array(&log.input, ctx);
    let contract = contract_obj(addr, caller, value, input, ctx);

    let err = match &log.error {
        Some(e) => JsValue::from(JsString::from(e.as_str())),
        None => JsValue::undefined(),
    };
    let mut log_o = ObjectInitializer::new(ctx);
    log_o.property(js_string!("op"), op, ATTR);
    log_o.property(js_string!("stack"), stack, ATTR);
    log_o.property(js_string!("memory"), memory, ATTR);
    log_o.property(js_string!("contract"), contract, ATTR);
    log_o.property(js_string!("_pc"), JsValue::from(log.pc as f64), ATTR);
    log_o.property(js_string!("_gas"), JsValue::from(log.gas as f64), ATTR);
    log_o.property(js_string!("_cost"), JsValue::from(log.cost as f64), ATTR);
    log_o.property(js_string!("_depth"), JsValue::from(log.depth as f64), ATTR);
    log_o.property(
        js_string!("_refund"),
        JsValue::from(log.refund as f64),
        ATTR,
    );
    log_o.property(js_string!("_error"), err, ATTR);
    add_get(&mut log_o, "getPC", "_pc");
    add_get(&mut log_o, "getGas", "_gas");
    add_get(&mut log_o, "getCost", "_cost");
    add_get(&mut log_o, "getDepth", "_depth");
    add_get(&mut log_o, "getRefund", "_refund");
    add_get(&mut log_o, "getError", "_error");
    Ok(log_o.build().into())
}

fn contract_obj(
    addr: JsValue,
    caller: JsValue,
    value: JsValue,
    input: JsValue,
    ctx: &mut Context,
) -> JsObject {
    let mut c = ObjectInitializer::new(ctx);
    c.property(js_string!("_addr"), addr, ATTR);
    c.property(js_string!("_caller"), caller, ATTR);
    c.property(js_string!("_value"), value, ATTR);
    c.property(js_string!("_input"), input, ATTR);
    add_get(&mut c, "getAddress", "_addr");
    add_get(&mut c, "getCaller", "_caller");
    add_get(&mut c, "getValue", "_value");
    add_get(&mut c, "getInput", "_input");
    c.build()
}

fn add_get(o: &mut ObjectInitializer<'_>, name: &'static str, field: &'static str) {
    o.function(
        NativeFunction::from_copy_closure(move |this, _, ctx| {
            this.as_object()
                .ok_or_else(|| typ(name))?
                .get(JsString::from(field), ctx)
        }),
        JsString::from(name),
        0,
    );
}

fn enter_object(frame: &EnterFrame, ctx: &mut Context) -> Result<JsValue, String> {
    let typ_v = JsValue::from(JsString::from(frame.typ));
    let from = bytes_array(frame.from.as_slice(), ctx);
    let to = match frame.to {
        Some(t) => bytes_array(t.as_slice(), ctx),
        None => JsValue::null(),
    };
    let input = bytes_array(&frame.input, ctx);
    let gas = JsValue::from(frame.gas as f64);
    let value = u256_js(frame.value, ctx).map_err(js_err)?;
    let mut o = ObjectInitializer::new(ctx);
    o.property(js_string!("typ"), typ_v, ATTR);
    o.property(js_string!("from"), from, ATTR);
    o.property(js_string!("to"), to, ATTR);
    o.property(js_string!("input"), input, ATTR);
    o.property(js_string!("gas"), gas, ATTR);
    o.property(js_string!("value"), value, ATTR);
    add_get(&mut o, "getType", "typ");
    add_get(&mut o, "getFrom", "from");
    add_get(&mut o, "getTo", "to");
    add_get(&mut o, "getInput", "input");
    add_get(&mut o, "getGas", "gas");
    add_get(&mut o, "getValue", "value");
    Ok(o.build().into())
}

fn exit_object(frame: &ExitFrame, ctx: &mut Context) -> Result<JsValue, String> {
    let gas = JsValue::from(frame.gas_used as f64);
    let output = bytes_array(&frame.output, ctx);
    let err = match &frame.error {
        Some(e) => JsValue::from(JsString::from(e.as_str())),
        None => JsValue::undefined(),
    };
    let mut o = ObjectInitializer::new(ctx);
    o.property(js_string!("gasUsed"), gas, ATTR);
    o.property(js_string!("output"), output, ATTR);
    o.property(js_string!("error"), err, ATTR);
    add_get(&mut o, "getGasUsed", "gasUsed");
    add_get(&mut o, "getOutput", "output");
    add_get(&mut o, "getError", "error");
    Ok(o.build().into())
}

fn ctx_object(o: &LiveTxOutcome, ctx: &mut Context) -> Result<JsValue, String> {
    let typ_v = JsValue::from(JsString::from(o.typ));
    let from = bytes_array(o.from.as_slice(), ctx);
    let to = match o.to {
        Some(t) => bytes_array(t.as_slice(), ctx),
        None => JsValue::null(),
    };
    let input = bytes_array(&o.input, ctx);
    let output = bytes_array(&o.output, ctx);
    let value = u256_js(o.value, ctx).map_err(js_err)?;
    let err = match &o.error {
        Some(e) => JsValue::from(JsString::from(e.as_str())),
        None => JsValue::undefined(),
    };
    let gas_price = JsValue::from(
        JsBigInt::from_string_radix(&format!("{:x}", o.gas_price), 16)
            .ok_or_else(|| "invalid gas price".to_owned())?,
    );
    let block_hash = bytes_array(o.block_hash.as_slice(), ctx);
    let tx_hash = bytes_array(o.tx_hash.as_slice(), ctx);
    let coinbase = bytes_array(o.coinbase.as_slice(), ctx);
    let mut c = ObjectInitializer::new(ctx);
    c.property(js_string!("type"), typ_v, ATTR);
    c.property(js_string!("from"), from, ATTR);
    c.property(js_string!("to"), to, ATTR);
    c.property(js_string!("input"), input, ATTR);
    c.property(js_string!("gas"), JsValue::from(o.gas as f64), ATTR);
    c.property(
        js_string!("gasUsed"),
        JsValue::from(o.gas_used as f64),
        ATTR,
    );
    c.property(js_string!("gasPrice"), gas_price, ATTR);
    c.property(js_string!("value"), value, ATTR);
    c.property(js_string!("block"), JsValue::from(o.block as f64), ATTR);
    c.property(js_string!("output"), output, ATTR);
    c.property(js_string!("error"), err, ATTR);
    c.property(
        js_string!("intrinsicGas"),
        JsValue::from(o.intrinsic_gas as f64),
        ATTR,
    );
    c.property(js_string!("blockHash"), block_hash, ATTR);
    c.property(
        js_string!("txIndex"),
        JsValue::from(o.tx_index as f64),
        ATTR,
    );
    c.property(js_string!("txHash"), tx_hash, ATTR);
    c.property(js_string!("coinbase"), coinbase, ATTR);
    Ok(c.build().into())
}

/// Live journaled state as geth's JS `db` object. Methods read through [`CURRENT_DB`],
/// which is set only for the duration of `step` / `fault` / `result`.
fn db_object(ctx: &mut Context) -> Result<JsValue, String> {
    let mut o = ObjectInitializer::new(ctx);
    o.function(
        NativeFunction::from_copy_closure(|_, args, ctx| {
            let a = addr_arg(args, ctx)?;
            let bal = live_db(|db| db.balance(a))?;
            u256_js(bal, ctx)
        }),
        js_string!("getBalance"),
        1,
    );
    o.function(
        NativeFunction::from_copy_closure(|_, args, ctx| {
            let a = addr_arg(args, ctx)?;
            let n = live_db(|db| db.nonce(a))?;
            Ok(JsValue::from(n as f64))
        }),
        js_string!("getNonce"),
        1,
    );
    o.function(
        NativeFunction::from_copy_closure(|_, args, ctx| {
            let a = addr_arg(args, ctx)?;
            let code = live_db(|db| db.code(a))?;
            Ok(bytes_array(&code, ctx))
        }),
        js_string!("getCode"),
        1,
    );
    o.function(
        NativeFunction::from_copy_closure(|_, args, ctx| {
            let a = addr_arg(args, ctx)?;
            let slot = word_arg(args.get_or_undefined(1), ctx)?;
            let v = live_db(|db| db.state(a, slot))?;
            Ok(bytes_array(v.as_slice(), ctx))
        }),
        js_string!("getState"),
        2,
    );
    o.function(
        NativeFunction::from_copy_closure(|_, args, ctx| {
            let a = addr_arg(args, ctx)?;
            let yes = live_db(|db| db.exists(a))?;
            Ok(JsValue::from(yes))
        }),
        js_string!("exists"),
        1,
    );
    Ok(o.build().into())
}

fn addr_arg(args: &[JsValue], ctx: &mut Context) -> JsResult<Address> {
    word20(value_to_bytes(args.get_or_undefined(0), ctx)?)
}

fn word20(b: Vec<u8>) -> JsResult<Address> {
    let mut a = [0u8; 20];
    if b.len() >= 20 {
        a.copy_from_slice(&b[b.len() - 20..]);
    } else {
        a[20 - b.len()..].copy_from_slice(&b);
    }
    Ok(Address::from(a))
}

fn word_arg(v: &JsValue, ctx: &mut Context) -> JsResult<B256> {
    let b = value_to_bytes(v, ctx)?;
    let mut w = [0u8; 32];
    if b.len() >= 32 {
        w.copy_from_slice(&b[b.len() - 32..]);
    } else {
        w[32 - b.len()..].copy_from_slice(&b);
    }
    Ok(B256::from(w))
}

/// Whether `name` is JS source or a bundled JS tracer name (native names are checked first).
pub fn is_js_tracer(name: &str) -> bool {
    let t = name.trim_start();
    t == "opcountTracer" || t.starts_with('{') || t.starts_with("function")
}

/// Bundled JS, if `name` is a registered JS tracer.
pub fn bundled(name: &str) -> Option<&'static str> {
    match name.trim() {
        "opcountTracer" => Some(OPCOUNT_TRACER),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use alloy_primitives::{address, keccak256, Bytes};
    use std::collections::BTreeMap;
    use xone_consensus::chain::{BlockReader, HeaderView, SignTx};
    use xone_executor::call::{call_traced, call_traced_live, CallMsg};
    use xone_executor::simulate::{trace_sequence_live, SeqItem};
    use xone_executor::trace::{TraceKind, TxTrace};
    use xone_executor::Env;
    use xone_primitives::{Header, WideBalance};
    use xone_state::{Account, StateRead};

    const STORE: Address = address!("00000000000000000000000000000000000000aa");
    const RICH: Address = address!("00000000000000000000000000000000000000cc");
    /// Neither from, to, caller, contract, coinbase, nor an address on the STORE stack.
    const OTHER: Address = address!("00000000000000000000000000000000000000dd");
    const OTHER_BAL: u64 = 12_345;
    const OTHER_SLOT_VAL: u64 = 0x00ab_cdef;

    #[derive(Default)]
    struct Mem {
        accounts: BTreeMap<Address, Account>,
        codes: BTreeMap<B256, Bytes>,
        storage: BTreeMap<(Address, B256), U256>,
    }

    impl Mem {
        fn contract(&mut self, a: Address, code: &[u8]) {
            let h = keccak256(code);
            self.codes.insert(h, Bytes::copy_from_slice(code));
            self.accounts.insert(
                a,
                Account {
                    code_hash: h,
                    ..Account::default()
                },
            );
        }
    }

    impl StateRead for Mem {
        fn account(&self, a: Address) -> Option<Account> {
            self.accounts.get(&a).cloned()
        }
        fn storage(&self, a: Address, k: B256) -> U256 {
            self.storage.get(&(a, k)).copied().unwrap_or(U256::ZERO)
        }
    }
    impl BlockReader for Mem {
        fn header(&self, _: B256, _: u64) -> Option<HeaderView> {
            None
        }
        fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<SignTx>> {
            None
        }
    }
    impl Env for Mem {
        fn hash_of(&self, _: u64) -> Option<B256> {
            None
        }
        fn masternodes_at(&self, _: u64) -> Option<Vec<Address>> {
            None
        }
        fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
            vec![]
        }
        fn code(&self, h: B256) -> Option<Bytes> {
            self.codes.get(&h).cloned()
        }
        fn standby_pool(&self, _: u64) -> Option<Vec<Address>> {
            None
        }
        fn burn(&self, _: u64) -> Option<U256> {
            None
        }
    }

    fn setup() -> (xone_chainspec::ChainSpec, Mem, Header) {
        let mut m = Mem::default();
        m.contract(
            STORE,
            &[
                0x60, 0x2a, 0x60, 0x00, 0x55, 0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60,
                0x00, 0xf3,
            ],
        );
        m.accounts.insert(
            RICH,
            Account {
                balance: WideBalance::from(U256::from(10u64).pow(U256::from(18u64))),
                ..Account::default()
            },
        );
        m.accounts.insert(
            OTHER,
            Account {
                balance: WideBalance::from(U256::from(OTHER_BAL)),
                ..Account::default()
            },
        );
        m.storage.insert(
            (OTHER, B256::from(U256::from(1u64))),
            U256::from(OTHER_SLOT_VAL),
        );
        let header = Header {
            number: 1_000,
            gas_limit: 50_000_000,
            timestamp: 1_600_000_000,
            ..Header::default()
        };
        (xone_chainspec::apothem(), m, header)
    }

    fn msg(to: Address) -> CallMsg {
        CallMsg {
            from: RICH,
            to: Some(to),
            gas: 50_000_000,
            ..CallMsg::default()
        }
    }

    fn run_js(source: &str) -> Value {
        let (spec, mem, header) = setup();
        let js = JsTracer::new(source, None, BTreeSet::new(), JsLimits::default()).unwrap();
        let hook: std::rc::Rc<std::cell::RefCell<dyn LiveHooks>> =
            std::rc::Rc::new(std::cell::RefCell::new(js));
        let cancel = AtomicBool::new(false);
        let (_, out) = call_traced_live(
            &spec,
            &mem,
            &header,
            &mem,
            &msg(STORE),
            hook,
            1_000_000,
            Some(Instant::now() + Duration::from_secs(5)),
            &cancel,
        )
        .unwrap();
        out.result
    }

    #[test]
    fn wrap_source_parenthesizes_object_literals() {
        assert_eq!(wrap_source(" {a:1} "), "({a:1})");
        assert_eq!(wrap_source("function(){}"), "function(){}");
    }

    #[test]
    fn bundled_opcount_matches_native_opcode_steps() {
        let (spec, mem, header) = setup();
        let (_, t) =
            call_traced(&spec, &mem, &header, &mem, &msg(STORE), TraceKind::Opcodes).unwrap();
        let TxTrace::Opcodes(s) = t else {
            panic!("not opcodes")
        };
        let got = run_js(OPCOUNT_TRACER);
        assert_eq!(got, Value::from(s.steps));
        assert!(s.steps > 0);
    }

    #[test]
    fn fourbyte_tracer_counts_top_level_and_subcalls_by_selector_and_size() {
        // CALLER stores selector 0x11223344 at memory 28..32 and STATICCALLs STORE with the 8 bytes
        // at 28 (selector + 4 bytes); the top-level call carries selector 0xa9059cbb + 32 bytes.
        const CALLER: Address = address!("00000000000000000000000000000000000000bb");
        let (spec, mut mem, header) = setup();
        mem.contract(
            CALLER,
            &[
                0x63, 0x11, 0x22, 0x33, 0x44, 0x60, 0x00, 0x52, 0x60, 0x00, 0x60, 0x00, 0x60, 0x08,
                0x60, 0x1c, 0x60, 0xaa, 0x5a, 0xfa, 0x00,
            ],
        );
        let mut data = vec![0xa9, 0x05, 0x9c, 0xbb];
        data.extend([0u8; 32]);
        let m = CallMsg {
            data: Bytes::from(data),
            ..msg(CALLER)
        };
        let js =
            JsTracer::new(FOURBYTE_TRACER, None, BTreeSet::new(), JsLimits::default()).unwrap();
        let hook: std::rc::Rc<std::cell::RefCell<dyn LiveHooks>> =
            std::rc::Rc::new(std::cell::RefCell::new(js));
        let cancel = AtomicBool::new(false);
        let (_, out) = call_traced_live(
            &spec,
            &mem,
            &header,
            &mem,
            &m,
            hook,
            1_000_000,
            Some(Instant::now() + Duration::from_secs(5)),
            &cancel,
        )
        .unwrap();
        assert_eq!(
            out.result,
            serde_json::json!({"0xa9059cbb-32": 1, "0x11223344-4": 1})
        );
    }

    #[test]
    fn fourbyte_tracer_skips_short_input() {
        // the top-level call to STORE has no input: nothing is counted
        assert_eq!(run_js(FOURBYTE_TRACER), serde_json::json!({}));
    }

    #[test]
    fn custom_tracer_records_opcodes_and_enter() {
        let ops = run_js(
            r#"{
                ops: [],
                step: function(log) { this.ops.push(log.op.toString()); },
                fault: function() {},
                enter: function() { this.entered = (this.entered||0)+1; },
                exit: function() {},
                result: function() { return {ops: this.ops, entered: this.entered}; }
            }"#,
        );
        let obj = ops.as_object().expect("object");
        let names: Vec<_> = obj["ops"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert!(names.contains(&"SSTORE".to_owned()), "{names:?}");
        assert!(names.contains(&"SLOAD".to_owned()), "{names:?}");
        assert!(names.contains(&"RETURN".to_owned()), "{names:?}");
        assert_eq!(obj["entered"], Value::from(1));
    }

    #[test]
    fn result_can_read_db_balance_and_ctx() {
        let v = run_js(
            r#"{
                step: function() {},
                fault: function() {},
                result: function(ctx, db) {
                    return {
                        typ: ctx.type,
                        gasUsed: ctx.gasUsed,
                        bal: toHex(db.getBalance(ctx.from))
                    };
                }
            }"#,
        );
        let obj = v.as_object().expect("object");
        assert_eq!(obj["typ"], Value::from("CALL"));
        let gas = obj["gasUsed"]
            .as_u64()
            .or_else(|| obj["gasUsed"].as_f64().map(|f| f as u64))
            .unwrap_or(0);
        assert!(gas > 0, "gasUsed = {:?}", obj["gasUsed"]);
        // balance of RICH is 10^18, as 0xde0b6b3a7640000
        let bal = obj["bal"].as_str().unwrap();
        assert!(bal.starts_with("0x"), "{bal}");
        assert_ne!(bal, "0x", "{bal}");
    }

    #[test]
    fn db_reads_an_account_and_slot_not_in_the_old_snapshot() {
        // OTHER is not from/to/caller/contract/coinbase and is never pushed on the stack of
        // STORE, so the previous step snapshot would have returned empty/zero here.
        let src = format!(
            r#"{{
                step: function(log, db) {{
                    this.bal = toHex(db.getBalance(toAddress("{other}")));
                    this.slot = toHex(db.getState(toAddress("{other}"), toWord("0x01")));
                    this.present = db.exists(toAddress("{other}"));
                }},
                fault: function() {{}},
                result: function(ctx, db) {{
                    return {{
                        stepBal: this.bal,
                        stepSlot: this.slot,
                        stepExists: this.present,
                        resultBal: toHex(db.getBalance(toAddress("{other}"))),
                        resultSlot: toHex(db.getState(toAddress("{other}"), toWord("0x01"))),
                        resultExists: db.exists(toAddress("{other}"))
                    }};
                }}
            }}"#,
            other = format!("{:#x}", OTHER)
        );
        let v = run_js(&src);
        let obj = v.as_object().expect("object");
        let expect_bal = format!("0x{OTHER_BAL:x}");
        let expect_slot = format!("0x{OTHER_SLOT_VAL:08x}");
        for key in ["stepBal", "resultBal"] {
            let got = obj[key].as_str().unwrap_or("?");
            assert_eq!(
                got, expect_bal,
                "{key} = {got}, want {expect_bal} in {obj:?}"
            );
        }
        for key in ["stepSlot", "resultSlot"] {
            let got = obj[key].as_str().unwrap_or("?");
            // toHex of a 32-byte word keeps leading zeros after 0x, or may strip them.
            let got_n = u64::from_str_radix(got.trim_start_matches("0x"), 16).unwrap_or(0);
            assert_eq!(
                got_n, OTHER_SLOT_VAL,
                "{key} = {got}, want {expect_slot} in {obj:?}"
            );
        }
        assert_eq!(obj["stepExists"], Value::from(true), "{obj:?}");
        assert_eq!(obj["resultExists"], Value::from(true), "{obj:?}");
    }

    #[test]
    fn sequence_live_resets_the_tracer_between_items() {
        let (spec, mem, header) = setup();
        let js = JsTracer::new(OPCOUNT_TRACER, None, BTreeSet::new(), JsLimits::default()).unwrap();
        let hook: std::rc::Rc<std::cell::RefCell<dyn LiveHooks>> =
            std::rc::Rc::new(std::cell::RefCell::new(js));
        let cancel = AtomicBool::new(false);
        let items = vec![
            SeqItem::Call(Box::new(msg(STORE))),
            SeqItem::Call(Box::new(msg(STORE))),
        ];
        let mut outs = Vec::new();
        trace_sequence_live(
            &spec,
            &mem,
            &header,
            &mem,
            &items,
            hook,
            1_000_000,
            Some(Instant::now() + Duration::from_secs(5)),
            &cancel,
            &mut |o| {
                outs.push(o);
                true
            },
        )
        .unwrap();
        assert_eq!(outs.len(), 2, "{outs:?}");
        let num = |v: &Value| {
            v.as_u64()
                .or_else(|| v.as_f64().map(|f| f as u64))
                .unwrap_or(0)
        };
        let a = num(&outs[0].result);
        let b = num(&outs[1].result);
        assert!(
            a > 0 && b > 0,
            "counts {a}, {b} in {:?}/{:?}",
            outs[0].result,
            outs[1].result
        );
        // A fresh JS object per item: both STORE calls have the same opcode count.
        assert_eq!(a, b, "{:?} vs {:?}", outs[0].result, outs[1].result);
    }

    #[test]
    fn step_budget_stops_the_tracer() {
        let (spec, mem, header) = setup();
        let js = JsTracer::new(
            OPCOUNT_TRACER,
            None,
            BTreeSet::new(),
            JsLimits::new(1, None),
        )
        .unwrap();
        let hook: std::rc::Rc<std::cell::RefCell<dyn LiveHooks>> =
            std::rc::Rc::new(std::cell::RefCell::new(js));
        let cancel = AtomicBool::new(false);
        let err = call_traced_live(
            &spec,
            &mem,
            &header,
            &mem,
            &msg(STORE),
            hook,
            1, // budget of 1 step
            None,
            &cancel,
        )
        .unwrap_err();
        let t = err.to_string();
        assert!(t.contains("budget") || t.contains("step"), "{t}");
    }
}
