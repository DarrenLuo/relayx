//! W3C Trace Context (`traceparent` / `tracestate`) propagation over MQTT 5.0 `User-Property`.
//! With `otel`, the SDK's `TraceContextPropagator` handles parsing and injection.

use relayx_proto::MqttStr;
#[cfg(feature = "otel")]
use {
    opentelemetry::{
        propagation::{Extractor, Injector, TextMapPropagator},
        trace::{SpanContext, SpanId, TraceContextExt, TraceFlags, TraceId, TraceState},
        Context,
    },
    opentelemetry_sdk::propagation::TraceContextPropagator,
    std::str::FromStr,
};

/// Parsed W3C Trace Context `traceparent` header value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceParent {
    /// 128-bit globally unique trace identifier (guaranteed non-zero).
    pub trace_id: [u8; 16],
    /// 64-bit parent span identifier (guaranteed non-zero).
    pub parent_id: [u8; 8],
    /// 8-bit W3C trace flags bitfield (`0x01` = sampled).
    pub trace_flags: u8,
}

#[cfg(feature = "otel")]
impl TraceParent {
    /// Parse a W3C `traceparent` header string via `TraceContextPropagator`.
    pub fn parse(header: &str) -> Option<Self> {
        let cx = TraceContextPropagator::new().extract(&SingleTraceParentExtractor(header.trim()));
        Self::from_span_context(cx.span().span_context())
    }

    /// Construct a [`TraceParent`] from a valid OpenTelemetry `SpanContext`.
    pub fn from_span_context(sc: &SpanContext) -> Option<Self> {
        if !sc.is_valid() {
            return None;
        }
        Some(Self {
            trace_id: sc.trace_id().to_bytes(),
            parent_id: sc.span_id().to_bytes(),
            trace_flags: sc.trace_flags().to_u8(),
        })
    }

    /// Convert this [`TraceParent`] and optional `tracestate` into a remote OpenTelemetry `SpanContext`.
    pub fn to_span_context(&self, tracestate: Option<&str>) -> SpanContext {
        let state = tracestate
            .and_then(|raw| TraceState::from_str(raw.trim()).ok())
            .unwrap_or_default();
        SpanContext::new(
            TraceId::from_bytes(self.trace_id),
            SpanId::from_bytes(self.parent_id),
            TraceFlags::new(self.trace_flags),
            true,
            state,
        )
    }

    /// Format this trace context as a canonical lowercase W3C `traceparent` header string.
    pub fn format(&self) -> String {
        let cx = Context::new().with_remote_span_context(self.to_span_context(None));
        let mut out = String::new();
        TraceContextPropagator::new().inject_context(&cx, &mut SingleTraceParentInjector(&mut out));
        out
    }
}

#[cfg(not(feature = "otel"))]
impl TraceParent {
    /// Parse the fixed-width lowercase hexadecimal fields of W3C version 00.
    pub fn parse(header: &str) -> Option<Self> {
        let mut fields = header.trim().strip_prefix("00-")?.split('-');
        let trace = fields.next()?;
        let parent = fields.next()?;
        let flags = fields.next()?;
        if trace.len() != 32 || parent.len() != 16 || flags.len() != 2 || fields.next().is_some() {
            return None;
        }
        if !trace
            .bytes()
            .chain(parent.bytes())
            .chain(flags.bytes())
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        let trace_id = u128::from_str_radix(trace, 16).ok()?;
        let parent_id = u64::from_str_radix(parent, 16).ok()?;
        if trace_id == 0 || parent_id == 0 {
            return None;
        }
        Some(Self {
            trace_id: trace_id.to_be_bytes(),
            parent_id: parent_id.to_be_bytes(),
            trace_flags: u8::from_str_radix(flags, 16).ok()?,
        })
    }

    /// Format the canonical version 00 header.
    pub fn format(&self) -> String {
        format!(
            "00-{:032x}-{:016x}-{:02x}",
            u128::from_be_bytes(self.trace_id),
            u64::from_be_bytes(self.parent_id),
            self.trace_flags
        )
    }
}

impl TraceParent {
    /// Return the lowercase 32-character hexadecimal trace ID.
    pub fn trace_id_hex(&self) -> String {
        format!("{:032x}", u128::from_be_bytes(self.trace_id))
    }

    /// Return the lowercase 16-character hexadecimal parent span ID.
    pub fn parent_id_hex(&self) -> String {
        format!("{:016x}", u64::from_be_bytes(self.parent_id))
    }

    /// Return `true` when the W3C `sampled` flag (`0x01`) is set.
    #[inline]
    pub fn is_sampled(&self) -> bool {
        (self.trace_flags & 0x01) != 0
    }
}

#[cfg(feature = "otel")]
/// Extract an OpenTelemetry `Context` from MQTT 5.0 `User-Property` headers via `TraceContextPropagator`.
pub fn extract_context_from_user_properties(props: &[(MqttStr, MqttStr)]) -> Context {
    TraceContextPropagator::new().extract(&MqttUserPropsExtractor(props))
}

/// Extract and parse a W3C `traceparent` value from MQTT 5.0 `User-Property` headers.
pub fn extract_from_user_properties(props: &[(MqttStr, MqttStr)]) -> Option<TraceParent> {
    #[cfg(feature = "otel")]
    {
        let cx = extract_context_from_user_properties(props);
        TraceParent::from_span_context(cx.span().span_context())
    }
    #[cfg(not(feature = "otel"))]
    {
        TraceParent::parse(property(props, "traceparent")?)
    }
}

/// Extract an optional W3C `tracestate` header value from MQTT 5.0 `User-Property` headers.
pub fn extract_tracestate(props: &[(MqttStr, MqttStr)]) -> Option<String> {
    for (k, v) in props {
        if k.as_str().eq_ignore_ascii_case("tracestate") {
            let trimmed = v.as_str().trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Inject a W3C `traceparent` header (and optional `tracestate`) into MQTT 5.0 `User-Property`
/// headers, replacing any existing `traceparent` in place.
pub fn inject_trace_context(
    props: &mut Vec<(MqttStr, MqttStr)>,
    traceparent: &TraceParent,
    tracestate: Option<&str>,
) {
    let effective_ts = tracestate
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| extract_tracestate(props));
    #[cfg(feature = "otel")]
    {
        let cx = Context::new()
            .with_remote_span_context(traceparent.to_span_context(effective_ts.as_deref()));
        TraceContextPropagator::new().inject_context(&cx, &mut MqttUserPropsInjector(props));
    }
    #[cfg(not(feature = "otel"))]
    {
        set_property(props, "traceparent", traceparent.format());
        if let Some(ts) = effective_ts {
            set_property(props, "tracestate", ts);
        }
    }
}

#[cfg(feature = "otel")]
struct SingleTraceParentExtractor<'a>(&'a str);

#[cfg(feature = "otel")]
impl Extractor for SingleTraceParentExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        if key.eq_ignore_ascii_case("traceparent") {
            Some(self.0)
        } else {
            None
        }
    }

    fn keys(&self) -> Vec<&str> {
        vec!["traceparent"]
    }
}

#[cfg(feature = "otel")]
struct SingleTraceParentInjector<'a>(&'a mut String);

#[cfg(feature = "otel")]
impl Injector for SingleTraceParentInjector<'_> {
    fn set(&mut self, key: &str, value: String) {
        if key.eq_ignore_ascii_case("traceparent") {
            *self.0 = value;
        }
    }
}

#[cfg(feature = "otel")]
struct MqttUserPropsExtractor<'a>(&'a [(MqttStr, MqttStr)]);

#[cfg(feature = "otel")]
impl Extractor for MqttUserPropsExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        property(self.0, key)
    }

    fn keys(&self) -> Vec<&str> {
        self.0.iter().map(|(k, _)| k.as_str()).collect()
    }
}

#[cfg(feature = "otel")]
struct MqttUserPropsInjector<'a>(&'a mut Vec<(MqttStr, MqttStr)>);

#[cfg(feature = "otel")]
impl Injector for MqttUserPropsInjector<'_> {
    fn set(&mut self, key: &str, value: String) {
        if !value.is_empty() {
            set_property(self.0, key, value);
        }
    }
}

fn property<'a>(props: &'a [(MqttStr, MqttStr)], key: &str) -> Option<&'a str> {
    props
        .iter()
        .find(|(k, _)| k.as_str().eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str().trim())
}

fn set_property(props: &mut Vec<(MqttStr, MqttStr)>, key: &str, value: String) {
    let val = MqttStr::from(value);
    for (k, v) in props.iter_mut() {
        if k.as_str().eq_ignore_ascii_case(key) {
            *v = val;
            return;
        }
    }
    props.push((MqttStr::from(key), val));
}
