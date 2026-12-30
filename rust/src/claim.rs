use serde_json::Value;

/// What [`Caller::claim`](crate::Caller::claim) and
/// [`Caller::claims`](crate::Caller::claims) convert a claim to: `String`,
/// `bool`, `i32`, `i64`, `u32`, `u64` or `f64`.
pub trait ClaimType: sealed::Convert {}

mod sealed {
    use serde_json::Value;

    pub trait Convert: Sized {
        /// How the warnings name the type: as the other implementations do.
        const NAME: &'static str;
        /// As is when it already has that type, from a string strictly, never
        /// from anything else.
        fn convert(value: &Value) -> Option<Self>;
    }
}
use sealed::Convert;

impl Convert for String {
    const NAME: &'static str = "string";
    fn convert(value: &Value) -> Option<Self> {
        value.as_str().map(str::to_owned)
    }
}

impl Convert for bool {
    const NAME: &'static str = "boolean";
    fn convert(value: &Value) -> Option<Self> {
        match value {
            Value::Bool(b) => Some(*b),
            Value::String(s) if s == "true" => Some(true),
            Value::String(s) if s == "false" => Some(false),
            _ => None,
        }
    }
}

impl Convert for f64 {
    const NAME: &'static str = "number";
    fn convert(value: &Value) -> Option<Self> {
        let number: Option<f64> = match value {
            Value::Number(n) => n.as_f64(),
            Value::String(s) => s.trim().parse().ok(),
            _ => None,
        };
        number.filter(|n| n.is_finite())
    }
}

/// A whole number, exactly when it is written as one; `5000.0` and `"5e3"` too.
fn integer(value: &Value) -> Option<i128> {
    let exact = match value {
        Value::Number(n) => n.as_i64().map(i128::from).or(n.as_u64().map(i128::from)),
        Value::String(s) => s.trim().parse().ok(),
        _ => return None,
    };
    exact.or_else(|| {
        let n = f64::convert(value)?;
        // Beyond, no integer type here holds it.
        (n.fract() == 0.0 && n.abs() < 1e20).then_some(n as i128)
    })
}

macro_rules! integers {
    ($($t:ty),*) => {$(
        impl Convert for $t {
            const NAME: &'static str = "number";
            fn convert(value: &Value) -> Option<Self> {
                integer(value)?.try_into().ok()
            }
        }
        impl ClaimType for $t {}
    )*};
}
integers!(i32, i64, u32, u64);
impl ClaimType for String {}
impl ClaimType for bool {}
impl ClaimType for f64 {}

fn absent(raw: &Value) -> bool {
    raw.is_null() || raw.as_str() == Some("")
}

pub(crate) fn one<T: ClaimType>(raw: Value, name: &str) -> Option<T> {
    if absent(&raw) {
        return None;
    }
    let value = T::convert(&raw);
    if value.is_none() {
        invalid(name, T::NAME);
    }
    value
}

pub(crate) fn list<T: ClaimType>(raw: Value, name: &str) -> Vec<T> {
    if absent(&raw) {
        return Vec::new();
    }
    let items = match raw {
        Value::String(raw) => match crate::roles::parse_list(&raw) {
            Some(items) => items,
            None => {
                invalid(name, &format!("{}[]", T::NAME));
                return Vec::new();
            }
        },
        Value::Array(items) => items,
        single => vec![single],
    };
    let out: Vec<T> = items.iter().filter_map(T::convert).collect();
    let dropped = items.len() - out.len();
    if dropped > 0 && out.is_empty() {
        // Nothing left of a list that had elements: as invalid as a single value of the wrong type.
        invalid(name, &format!("{}[]", T::NAME));
    } else if dropped > 0 {
        // Never the values: they come from the caller's token or headers.
        let expected = T::NAME;
        tracing::warn!(
            claim = name,
            "claim '{name}': {dropped} element(s) not of the expected type ({expected}) ignored"
        );
    }
    out
}

fn invalid(name: &str, expected: &str) {
    tracing::warn!(
        claim = name,
        "claim '{name}' is not of the expected type ({expected}): ignored"
    );
}
