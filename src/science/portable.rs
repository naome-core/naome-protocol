//! Closed, deterministic functions on the same typed boundary as native programs.
//! Each invocation gets fresh memory, no host imports and a shared fuel allowance.
use super::{
    Engine, Fraction, Id, MAX_MODULE_BYTES, MAX_VALUE_BYTES, Members, Problem::*, Type, Value,
    check_record,
};
use anyhow::{Context, Result, bail, ensure};
use std::sync::Arc;
use wasmi::{
    CompilationMode, Config, EnforcedLimits, ExternType, Instance, Store, StoreLimitsBuilder,
    TrapCode,
    ValType::{I32, I64},
};

pub(crate) const PAGE: usize = 65536;
pub(crate) const FUEL_PER_STEP: u64 = 1024;
pub(crate) const BLOCK: usize = 256;

pub(super) fn decode_hex(raw: &str, max: usize) -> Result<Vec<u8>> {
    ensure!(raw.len() <= 2 * max, Limit);
    check_record(!raw.bytes().any(|b| b.is_ascii_uppercase()))?;
    hex::decode(raw).context(Invalid)
}

pub(super) mod octets {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    use std::sync::Arc;

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(input: D) -> Result<Arc<[u8]>, D::Error> {
        let raw = String::deserialize(input)?;
        super::decode_hex(&raw, super::MAX_VALUE_BYTES)
            .map(Into::into)
            .map_err(D::Error::custom)
    }
}

pub(super) mod json_data {
    use crate::profile::unique_json;
    use serde::{Deserializer, Serialize, Serializer, de::Error};
    use std::sync::Arc;

    pub fn parse(data: &[u8]) -> serde_json::Result<serde_json::Value> {
        let mut reader = serde_json::Deserializer::from_slice(data);
        let value = unique_json::value(&mut reader)?;
        reader.end()?;
        Ok(value)
    }

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        parse(bytes)
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(input: D) -> Result<Arc<[u8]>, D::Error> {
        let data = unique_json::canonical_bytes(unique_json::buffered(input)?)
            .map_err(D::Error::custom)?;
        if data.len() > super::MAX_VALUE_BYTES {
            return Err(D::Error::custom(super::Limit));
        }
        Ok(data.into())
    }
}

impl Engine<'_> {
    /// Canonical field data, with no implicit access to the rest of the archive.
    pub(super) fn json_input(&mut self, schema: Id, value: impl serde::Serialize) -> Result<Value> {
        let data = crate::profile::unique_json::canonical_bytes(serde_json::to_value(value)?)?;
        if matches!(self.types[&schema], Type::Json) {
            ensure!(data.len() <= MAX_VALUE_BYTES, Limit);
            self.spend(data.len().div_ceil(BLOCK))?;
            return Ok(Value::Json {
                schema,
                data: data.into(),
            });
        }
        self.typed_bytes(schema, data.into(), 0)
    }

    /// A format is a distinct type even when two validators accept the same bytes.
    /// Its validator always receives a raw byte value, never the type being defined.
    pub(super) fn typed_bytes(
        &mut self,
        schema: Id,
        data: Arc<[u8]>,
        depth: usize,
    ) -> Result<Value> {
        ensure!(data.len() <= MAX_VALUE_BYTES, Limit);
        self.spend(data.len().div_ceil(BLOCK))?;
        match self.types[&schema] {
            Type::Bytes => {}
            Type::Json | Type::Text { .. } => {
                let value = json_data::parse(&data).context(InvalidEncoding(schema))?;
                if let Type::Text { allow_empty } = self.types[&schema] {
                    ensure!(
                        value
                            .as_str()
                            .is_some_and(|s| (allow_empty && s.is_empty()) || !s.trim().is_empty()),
                        InvalidEncoding(schema)
                    );
                }
                let canonical = crate::profile::unique_json::canonical_bytes(value)
                    .context(InvalidEncoding(schema))?;
                ensure!(canonical.len() <= MAX_VALUE_BYTES, Limit);
                return Ok(Value::Json {
                    schema,
                    data: canonical.into(),
                });
            }
            Type::Format { validator, raw } => {
                let input = Value::Bytes {
                    schema: raw,
                    data: data.clone(),
                };
                ensure!(
                    self.call(validator, &[input], depth + 1)?.truth()?,
                    InvalidEncoding(schema)
                );
            }
            _ => bail!(Incompatible),
        }
        Ok(Value::Bytes { schema, data })
    }
}

impl Value {
    pub(super) fn json_output(&self) -> Result<serde_json::Value> {
        let (Self::Bytes { data, .. } | Self::Json { data, .. }) = self else {
            bail!(Incompatible)
        };
        json_data::parse(data).context(Invalid)
    }
}

pub(super) struct Module {
    id: Id,
    code: wasmi::Module,
}

impl Module {
    pub fn bind(id: Id, hex: &str, engine: &mut Engine<'_>) -> Result<Self> {
        ensure!(hex.len() <= 2 * MAX_MODULE_BYTES, Limit);
        engine.spend(hex.len().div_ceil(64))?;
        let binary = decode_hex(hex, MAX_MODULE_BYTES).context(InvalidModule(id))?;
        ensure!(binary.starts_with(b"\0asm\x01\0\0\0"), InvalidModule(id));
        let mut config = Config::default();
        // Pin optional features even if another library enables them via Cargo.
        config
            .consume_fuel(true)
            .compilation_mode(CompilationMode::Eager)
            .allow_start_fn(false)
            .wasm_multi_memory(false)
            .wasm_memory64(false)
            .wasm_simd(false)
            .wasm_relaxed_simd(false)
            .enforced_limits(EnforcedLimits::strict());
        let code =
            wasmi::Module::new(&wasmi::Engine::new(&config), binary).context(InvalidModule(id))?;
        // A dormant proof import is checked without allocating an instance
        // or granting execution. Its declared interface must still be callable.
        let function = |name, params: &[wasmi::ValType], result| {
            matches!(code.get_export(name), Some(ExternType::Func(f))
                if f.params() == params && f.results() == [result])
        };
        ensure!(
            code.imports().next().is_none()
                && matches!(code.get_export("memory"), Some(ExternType::Memory(_)))
                && function("nao_alloc", &[I32], I32)
                && function("nao_eval", &[I32, I32], I64),
            InvalidModule(id)
        );
        Ok(Self { id, code })
    }

    pub fn evaluate(
        &self,
        engine: &mut Engine<'_>,
        args: &[Value],
        output: Option<Id>,
        depth: usize,
    ) -> Result<Value> {
        let id = self.id;
        engine.charge(depth)?;
        let grant = *engine.grants.wasm.get(&id).context(UnapprovedModule(id))?;
        let mut input = Frames {
            module: id,
            data: Vec::new(),
            space: grant.pages * PAGE,
            steps: engine.remaining(),
        };
        let framed = args
            .iter()
            .try_for_each(|arg| input.frame(engine, arg, engine.grants.limits.depth));
        engine.spend(engine.remaining() - input.steps)?;
        framed?;
        let usage = engine.trace.wasm.entry(id).or_insert(super::WasmUse {
            limit: grant,
            calls: 0,
            fuel: 0,
            peak_pages: 0,
        });
        let remaining = grant.fuel - usage.fuel;
        let fuel = remaining.min(input.steps as u64 * FUEL_PER_STEP);
        let trap = |error: wasmi::Error| match error.as_trap_code() {
            Some(TrapCode::OutOfFuel) if fuel < remaining => Budget,
            Some(TrapCode::OutOfFuel) => ModuleLimit(id),
            Some(TrapCode::GrowthOperationLimited) => ModuleMemory(id),
            _ => ModuleTrap(id),
        };
        let limits = StoreLimitsBuilder::new()
            .memory_size(grant.pages * PAGE)
            .instances(1)
            .tables(1)
            .memories(1)
            .table_elements(65536)
            .trap_on_grow_failure(true)
            .build();
        let mut store = Store::new(self.code.engine(), limits);
        store.limiter(|s| s);
        store.set_fuel(fuel).context(InvalidModule(id))?;
        let instance = Instance::new(&mut store, &self.code, &[]).context(ModuleMemory(id))?;
        let memory = instance
            .get_memory(&store, "memory")
            .context(InvalidModule(id))?;
        let allocate = instance
            .get_typed_func::<i32, i32>(&store, "nao_alloc")
            .context(InvalidModule(id))?;
        let run = instance
            .get_typed_func::<(i32, i32), i64>(&store, "nao_eval")
            .context(InvalidModule(id))?;
        let length = input.data.len() as i32;
        // Candidate selection may continue after a trap or an invalid
        // result. Those calls still consume their shared allowance.
        let result = (|| -> Result<i64> {
            let offset = allocate.call(&mut store, length).map_err(trap)?;
            memory
                .write(&mut store, offset as u32 as usize, &input.data)
                .context(ModuleMemory(id))?;
            Ok(run.call(&mut store, (offset, length)).map_err(trap)?)
        })();
        let spent = fuel - store.get_fuel().context(InvalidModule(id))?;
        let pages = memory.size(&store) as usize;
        usage.fuel += spent;
        usage.calls += 1;
        usage.peak_pages = usage.peak_pages.max(pages);
        engine.spend(spent.div_ceil(FUEL_PER_STEP) as usize + pages)?;
        let packed = result? as u64;
        let start = (packed >> 32) as usize;
        let len = packed as u32 as usize;
        ensure!(len <= MAX_VALUE_BYTES, ModuleOutput(id));
        let data = memory
            .data(&store)
            .get(start..)
            .and_then(|b| b.get(..len))
            .context(ModuleOutput(id))?;
        engine.spend(len.div_ceil(BLOCK))?;
        // Release the instance before a format validator can start another one.
        let data = data.to_vec();
        drop(store);
        self.decode(engine, output, &data, 0)
    }

    fn decode(
        &self,
        engine: &mut Engine<'_>,
        kind: Option<Id>,
        mut data: &[u8],
        depth: usize,
    ) -> Result<Value> {
        engine.charge(depth)?;
        let bad = ModuleOutput(self.id);
        let Some(schema) = kind else {
            return Ok(match data {
                [0] => Value::Truth { value: false },
                [1] => Value::Truth { value: true },
                [2] => Value::Unknown,
                _ => bail!(bad),
            });
        };
        match &engine.types[&schema].clone() {
            kind if kind.accepts_bytes() => engine.typed_bytes(schema, data.into(), depth),
            Type::Vocabulary(_) => engine
                .symbol(schema, std::str::from_utf8(data).context(bad)?)
                .context(bad),
            Type::Quantity { .. } => {
                ensure!(data.len() == 16, bad);
                let n = i64::from_le_bytes(data[..8].try_into()?);
                let d = i64::from_le_bytes(data[8..].try_into()?);
                Ok(Value::normalized(
                    schema,
                    Fraction::try_from([n, d]).context(bad)?,
                ))
            }
            Type::Datatype(datatype) => {
                let tag = std::str::from_utf8(take(&mut data).context(bad)?).context(bad)?;
                let slots = datatype.slots(tag).context(bad)?;
                let mut args = Vec::new();
                for &slot in slots.iter() {
                    args.push(self.decode(
                        engine,
                        Some(slot),
                        take(&mut data).context(bad)?,
                        depth + 1,
                    )?);
                }
                ensure!(data.is_empty(), bad);
                engine.construct(schema, tag, args)
            }
            _ => bail!(Incompatible),
        }
    }
}

/// Each argument and each child has a little-endian u32 byte length.
fn take<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (size, rest) = input.split_at_checked(4)?;
    let len = u32::from_le_bytes(size.try_into().ok()?) as usize;
    let (frame, tail) = rest.split_at_checked(len)?;
    *input = tail;
    Some(frame)
}

struct Frames {
    module: Id,
    data: Vec<u8>,
    space: usize,
    steps: usize,
}

impl Frames {
    fn append(&mut self, raw: &[u8]) -> Result<()> {
        self.steps = self
            .steps
            .checked_sub(raw.len().div_ceil(BLOCK))
            .context(Budget)?;
        self.space = self
            .space
            .checked_sub(raw.len())
            .context(ModuleMemory(self.module))?;
        self.data.extend_from_slice(raw);
        Ok(())
    }

    fn frame(&mut self, engine: &Engine<'_>, value: &Value, depth: usize) -> Result<()> {
        let start = self.data.len();
        self.append(&[0; 4])?;
        match value {
            Value::Bytes { data, .. } | Value::Json { data, .. } => self.append(data)?,
            Value::Symbol { term, .. } => self.append(term.as_bytes())?,
            Value::Number {
                value, unit: None, ..
            } => {
                let [n, d] = (*value).into();
                // nao-wasm/1 has exactly two signed 64-bit operands.
                self.append(&i64::try_from(n).context(Arithmetic)?.to_le_bytes())?;
                self.append(&i64::try_from(d).context(Arithmetic)?.to_le_bytes())?;
            }
            Value::Term {
                constructor, args, ..
            } => {
                self.append(&(constructor.len() as u32).to_le_bytes())?;
                self.append(constructor.as_bytes())?;
                for child in args.iter() {
                    self.frame(engine, child, depth.checked_sub(1).context(Depth)?)?;
                }
            }
            Value::Group { .. } => match engine.group(value)? {
                Members::Fields(fields) => {
                    for (_, item) in fields {
                        self.frame(engine, item, depth.checked_sub(1).context(Depth)?)?;
                    }
                }
                Members::Items(items) => {
                    for item in items.iter() {
                        self.frame(engine, item, depth.checked_sub(1).context(Depth)?)?;
                    }
                }
            },
            _ => bail!(Incompatible),
        }
        let len = (self.data.len() - start - 4) as u32;
        self.data[start..start + 4].copy_from_slice(&len.to_le_bytes());
        Ok(())
    }
}
