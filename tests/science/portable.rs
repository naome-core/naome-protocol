use super::*;
use naome_protocol::science::{Permissions, ScienceLimits, WASM_ABI, WasmGrant};

#[test]
fn each_recipient_can_set_native_limits_within_its_work_budget() -> Result<()> {
    let mut s = Study::new()?;
    let quantity = s.count()?;
    let unit = s.unit(quantity, [1, 1])?;
    let one = s.number(unit, 1)?;
    let parameters = (0..40).map(|i| format!("v{i}")).collect::<Vec<_>>();
    let mut steps = parameters
        .iter()
        .map(|name| json!({"op":"input","name":name}))
        .collect::<Vec<_>>();
    for i in 1..=300 {
        let last = if i == 1 { 0 } else { steps.len() - 1 };
        steps.push(json!({"op":"add","left":last,"right":i % parameters.len()}));
    }
    let sum = s.define(
        json!({"type":"method","parameters":parameters,"steps":steps}),
        parameters
            .iter()
            .map(|name| named("parameter", name, quantity))
            .chain([link("result-type", quantity)])
            .collect(),
    )?;
    let total = s.derive(
        sum,
        &parameters
            .iter()
            .map(|n| (n.as_str(), one))
            .collect::<Vec<_>>(),
    )?;
    let sequence = s.sequence(quantity)?;
    let length = s.program(
        &[("s", sequence)],
        json!({"type":"method","steps":[
        {"op":"input","name":"s"},{"op":"length","sequence":0}]}),
        vec![
            named("result-kind", "1", quantity),
            link("result-type", quantity),
        ],
    )?;
    let input = s.db.blob(&vec![42; 4096], s.access)?.id;
    let read = s.put(
        Kind::Occurrence,
        json!({}),
        vec![link("source-input", input), link("interpret", length)],
    )?;
    let tree = s.datatype(json!({"empty":[],"next":["self"]}))?;
    let mut value = json!(["empty"]);
    for _ in 0..32 {
        value = json!(["next", value]);
    }
    let deep = s.typed_reading(tree, input, json!({"value":value}))?;
    let default = s.policy(None)?;
    let limits = ScienceLimits {
        program_steps: 340,
        arity: 40,
        depth: 32,
        source_bytes: 4096,
    };
    let allowed = s.grants(Permissions {
        limits,
        ..Default::default()
    })?;
    let rejected = Permissions {
        limits: ScienceLimits {
            depth: ScienceLimits::CEILINGS.depth + 1,
            ..limits
        },
        ..Default::default()
    };
    assert!(rejected.document("test", &s.definitions).is_err());
    let rule = s.above(quantity, unit, 300)?;
    let q = s.query(
        rule,
        total,
        s.grants(Permissions {
            limits,
            ..Default::default()
        })?,
    )?;
    let view = s.db.snapshot("resources", Default::default())?;
    let head = view.id()?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, view.id()?)?;
    for db in [&s.db, &peer] {
        let compute = |policy, record| db.compute(head, policy, record, None, 10000);
        rejects(compute(default, total), Problem::InvalidDefinition(sum))?;
        rejects(compute(default, read), Problem::Limit)?;
        rejects(compute(default, deep), Problem::Depth)?;
        assert_eq!(
            json!(compute(allowed, total)?.value)["value"],
            json!([301, 1])
        );
        assert_eq!(
            json!(compute(allowed, read)?.value)["value"],
            json!([4096, 1])
        );
        assert_eq!(json!(compute(allowed, deep)?.value)["constructor"], "next");
        rejects(db.compute(head, allowed, total, None, 150), Problem::Budget)?;
        checked(db, head, &q, Standing::Supported)?;
    }
    Ok(())
}

const GRANT: WasmGrant = WasmGrant {
    fuel: 50000,
    pages: 2,
};

impl Study {
    pub(super) fn wasm(
        &mut self,
        args: &[(&str, Id)],
        output: Option<Id>,
        code: &str,
    ) -> Result<Id> {
        let wat = format!(
            r#"(module
            (memory (export "memory") 2)
            (func (export "nao_alloc") (param i32) (result i32) i32.const 32)
            (func (export "nao_eval") (param $ptr i32) (param $len i32) (result i64)
                {code}))"#
        );
        self.wasm_module(args, output, &wat)
    }

    pub(super) fn wasm_module(
        &mut self,
        args: &[(&str, Id)],
        output: Option<Id>,
        wat: &str,
    ) -> Result<Id> {
        let bytes = wat::parse_str(wat)?;
        let parameters = args.iter().map(|(name, _)| name).collect::<Vec<_>>();
        let mut links = args
            .iter()
            .map(|&(name, schema)| named("parameter", name, schema))
            .collect::<Vec<_>>();
        links.extend(output.map(|id| link("result-type", id)));
        self.define(
            json!({
                "type": "wasm",
                "abi": WASM_ABI,
                "parameters": parameters,
                "module": hex::encode(bytes)
            }),
            links,
        )
    }

    pub(super) fn permit(&self, programs: &[Id]) -> Result<Id> {
        self.grants(Permissions {
            wasm: programs.iter().map(|&id| (id, GRANT)).collect(),
            ..Default::default()
        })
    }

    pub(super) fn raw(&self, schema: Id, bytes: &[u8]) -> Result<Id> {
        let source = self.db.blob(bytes, self.access)?.id;
        self.typed_reading(schema, source, json!({}))
    }
}

#[test]
fn validators_and_decoders_travel_with_their_exact_types() -> Result<()> {
    let (mut s, count, unit) = Study::with_unit([1, 1])?;
    let raw = s.bytes()?;
    let check=s.wasm(&[("x",raw)],None,
        "i32.const 0 local.get $ptr i32.load8_u offset=4 i32.const 73 i32.eq i32.store8 i64.const 1")?;
    let format = s.define(
        json!({"type":"format","encoding":"tagged interval observations"}),
        vec![link("validator", check)],
    )?;
    let decode = s.wasm(
        &[("stream", format)],
        Some(count),
        "
        i32.const 0 local.get $ptr i64.load32_u i64.const 1 i64.sub i64.store
        i32.const 8 i64.const 1 i64.store i64.const 16",
    )?;
    let bytes = [&[73][..], &vec![17; 65537]].concat();
    let source = s.db.blob(&bytes, s.access)?.id;
    let read = |value| {
        s.put(
            Kind::Occurrence,
            json!({"value":[value,1]}),
            vec![link("source-input", source), link("interpret", decode)],
        )
    };
    let good = read(65537)?;
    let wrong = read(65536)?;
    let bad = s.raw(format, b"wrong tag")?;
    let refusal = s.policy(None)?;
    let small = s.permit(&[check, decode])?;
    let rule = s.above(count, unit, 65536)?;
    let grant = |programs: &[Id]| {
        s.grants(Permissions {
            wasm: programs.iter().map(|&id| (id, GRANT)).collect(),
            limits: ScienceLimits {
                source_bytes: bytes.len(),
                ..Default::default()
            },
            require_source_bytes: true,
            ..Default::default()
        })
    };
    let policy = grant(&[check, decode])?;
    let missing = grant(&[decode])?;
    let mut q = s.query(rule, good, policy)?;
    q.budget = 5000;
    let view = s.db.snapshot("decoder", Default::default())?;
    let head = view.id()?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, view.id()?)?;
    for db in [&s.db, &peer] {
        let compute = |p, input| db.compute(head, p, input, None, 5000);
        let c = compute(policy, good)?;
        assert_eq!(json!(c.value)["value"], json!([65537, 1]));
        assert_eq!(c.source_reads[&good].byte_range, [0, 65538]);
        assert_eq!(c.wasm.len(), 2);
        for id in [check, decode] {
            let usage = &c.wasm[&id];
            assert_eq!(usage.calls, 1);
            assert_eq!(usage.peak_pages, 2);
            assert!(usage.fuel > 0 && usage.fuel <= GRANT.fuel);
        }
        rejects(compute(policy, wrong), Problem::SourceMismatch(wrong))?;
        rejects(compute(policy, bad), Problem::InvalidEncoding(format))?;
        rejects(compute(refusal, good), Problem::UnapprovedModule(check))?;
        rejects(compute(missing, good), Problem::UnapprovedModule(check))?;
        rejects(compute(small, good), Problem::Limit)?;
        checked(db, head, &q, Standing::Supported)?;
        unresolved(
            db,
            head,
            &Query {
                policy: missing,
                ..q.clone()
            },
            Problem::UnapprovedModule(check),
        )?;
    }
    Ok(())
}

#[test]
fn decoding_and_audit_follow_one_partition_of_the_exact_source_window() -> Result<()> {
    let mut study = Study::new()?;
    let raw = study.bytes()?;
    let blocks = study.sequence(raw)?;
    let n = study.count()?;
    let unit = study.unit(n, [1, 1])?;
    // Read one decimal digit at the start of each block. Fold keeps the
    // prefix between calls, even when the last block contains only one byte.
    let append = study.wasm(
        &[("prefix", n), ("block", raw)],
        Some(n),
        "i32.const 0 local.get $ptr i64.load offset=4 i64.const 10 i64.mul
         local.get $ptr i64.load8_u offset=24 i64.add i64.store
         i32.const 8 i64.const 1 i64.store i64.const 16",
    )?;
    let decoder = study.program(
        &[("blocks", blocks)],
        json!({"type":"method","steps":[
          {"op":"input","name":"blocks"},{"op":"constant","value":[0,1]},
          {"op":"fold","sequence":0,"initial":1}
        ]}),
        vec![
            named("unit", "1", unit),
            named("function", "2", append),
            link("result-type", n),
        ],
    )?;
    // Read the three digits independently from their frames and check
    // the final partial frame and the value reported by the decoder.
    let checker = study.wasm(
        &[("blocks", blocks), ("value", n)],
        None,
        "i32.const 0 local.get $ptr i32.load i32.const 17 i32.eq
         local.get $ptr i32.load8_u offset=8 i32.const 4 i32.eq i32.and
         local.get $ptr i32.load8_u offset=14 i32.const 3 i32.eq i32.and
         local.get $ptr i32.load offset=16 i32.const 1 i32.eq i32.and
         local.get $ptr i32.load8_u offset=20 i32.const 2 i32.eq i32.and
         local.get $ptr i64.load offset=25 i64.const 432 i64.eq i32.and
         i32.store8 i64.const 1",
    )?;
    let data = [9, 4, 0, 3, 7, 2, 8];
    let blob = study.db.blob(&data, study.access)?.id;
    let file = study
        .db
        .capture(&data[..], "application/octet-stream", 2, study.access)?;
    let read = |source, size| {
        study.put(
            Kind::Occurrence,
            json!({"byte_range":[1,6],"chunk_bytes":size}),
            vec![link("source-input", source), link("interpret", decoder)],
        )
    };
    let audited = |id| {
        study.put(
            Kind::Derivation,
            json!({}),
            vec![link("audit-source", checker), link("observation", id)],
        )
    };
    let observed = read(blob, 2)?;
    let checked_read = audited(observed)?;
    let from_file = read(file, 2)?;
    let file_audit = audited(from_file)?;
    let different = read(blob, 3)?;
    let failed = audited(different)?;
    let empty = read(blob, 0)?;
    let narrow = study.grants(Permissions {
        limits: ScienceLimits {
            source_bytes: 4,
            ..Default::default()
        },
        wasm: vec![(append, GRANT)],
        ..Default::default()
    })?;
    let policy = study.grants(Permissions {
        auditors: vec![checker],
        wasm: vec![(append, GRANT), (checker, GRANT)],
        ..Default::default()
    })?;
    let rule = study.above(n, unit, 431)?;
    let q = study.query(
        rule,
        checked_read,
        study.grants(Permissions {
            require_audit: true,
            auditors: vec![checker],
            wasm: vec![(append, GRANT), (checker, GRANT)],
            ..Default::default()
        })?,
    )?;
    let file_query = study.query(rule, file_audit, q.policy)?;
    let view = study.db.snapshot("blocked inputs", Default::default())?;
    let recipient = Archive::memory()?;
    let head = recipient.merge_head(&study.db, view.id()?)?;
    for db in [&study.db, &recipient] {
        let run = |p, id| db.compute(head, p, id, None, 2000);
        let ok = run(policy, checked_read)?;
        assert_eq!(json!(ok.value)["value"], json!([432, 1]));
        assert_eq!(ok.source_reads[&observed].chunk_bytes, Some(2));
        let captured = run(policy, file_audit)?;
        assert_eq!(captured.value, ok.value);
        assert_eq!(captured.audits[&from_file], [checker].into());
        let read = &captured.source_reads[&from_file];
        assert_eq!(read.byte_range, [1, 6]);
        assert_eq!(read.chunk_bytes, Some(2));
        assert_eq!(read.interpreter, Some(decoder));
        assert_eq!(read.payload_sha256_verified, Some(false));
        rejects(run(narrow, from_file), Problem::Limit)?;
        checked(db, head, &file_query, Standing::Supported)?;
        assert_eq!(ok.wasm[&append].calls, 3);
        assert_eq!(ok.wasm[&checker].calls, 1);
        assert_eq!(
            json!(run(policy, different)?.value)["value"],
            json!([47, 1])
        );
        rejects(run(policy, failed), Problem::AuditFailed(different))?;
        rejects(run(narrow, observed), Problem::Limit)?;
        rejects(run(policy, empty), Problem::Limit)?;
        checked(db, head, &q, Standing::Supported)?;
    }
    Ok(())
}

#[test]
fn modules_have_no_ambient_inputs_and_must_return_a_valid_value() -> Result<()> {
    let mut s = Study::new()?;
    let raw = s.bytes()?;
    let input = s.raw(raw, b"j")?;
    let quantity = s.count()?;
    let args = [("x", raw)];
    let imported = s.wasm_module(
        &args,
        Some(raw),
        r#"(module (import "host" "data" (func)))"#,
    )?;
    let missing = s.wasm_module(&args, Some(raw), "(module)")?;
    let start = s.wasm_module(&args, Some(raw), "(module (func $init) (start $init))")?;
    let trap = s.wasm(&args, Some(raw), "unreachable")?;
    let runaway = s.wasm(&args, Some(raw), "(loop $l br $l) i64.const 0")?;
    let grow = s.wasm(&args, Some(raw), "i32.const 1 memory.grow drop i64.const 1")?;
    let bounds = s.wasm(&args, Some(raw), "i64.const 0xffffffff00000001")?;
    let unreduced = s.wasm(
        &args,
        Some(quantity),
        "i32.const 8 i64.const 2 i64.store i64.const 16",
    )?;
    let first = s.wasm(&args, Some(raw), "i64.const 1")?;
    let programs = [
        imported, missing, start, trap, runaway, grow, bounds, unreduced, first,
    ];
    let records = programs
        .iter()
        .map(|&id| s.derive(id, &[("x", input)]))
        .collect::<Result<Vec<_>>>()?;
    let policy = s.permit(&programs)?;
    let short = s.grants(Permissions {
        limits: ScienceLimits {
            source_bytes: 65536,
            ..Default::default()
        },
        wasm: vec![(first, WasmGrant { pages: 1, ..GRANT })],
        ..Default::default()
    })?;
    // The byte string fits one page by itself, but its frame also needs four bytes.
    let large_input = s.raw(raw, &vec![0; 65536])?;
    let large = s.derive(first, &[("x", large_input)])?;
    let denied = s.permit(&[first])?;
    let head = s.db.snapshot_id("methods", Default::default())?;
    let run = |p, index: usize| s.db.compute(head, p, records[index], None, 500);
    for (i, reason) in [
        Problem::InvalidModule(imported),
        Problem::InvalidModule(missing),
        Problem::InvalidModule(start),
        Problem::ModuleTrap(trap),
        Problem::ModuleLimit(runaway),
        Problem::ModuleMemory(grow),
        Problem::ModuleOutput(bounds),
        Problem::ModuleOutput(unreduced),
    ]
    .into_iter()
    .enumerate()
    {
        rejects(run(policy, i), reason)?;
    }
    rejects(run(denied, 3), Problem::UnapprovedModule(trap))?;
    rejects(run(short, 8), Problem::ModuleMemory(first))?;
    rejects(
        s.db.compute(head, short, large, None, 1000),
        Problem::ModuleMemory(first),
    )?;
    assert_eq!(json!(run(policy, 8)?.value)["hex"], "00");
    assert_eq!(s.db.snapshot_id("methods", Default::default())?, head);
    Ok(())
}

#[test]
fn unknown_portable_predicates_remain_unknown_under_negation() -> Result<()> {
    let mut study = Study::new()?;
    let raw = study.bytes()?;
    let value = study.raw(raw, b"unclassified")?;
    let undecided = study.returning(&[("x", raw)], None, &[2], "")?;
    let invert = study.program(
        &[("x", raw)],
        json!({"type":"rule","steps":[
            {"op":"input","name":"x"},{"op":"call","args":[0]},{"op":"not","input":1}
        ]}),
        vec![named("function", "1", undecided)],
    )?;
    let policy = study.permit(&[undecided])?;
    let query = study.query(invert, value, policy)?;
    let head = study.db.snapshot_id("undecided", Default::default())?;
    let receipt = checked(&study.db, head, &query, Standing::Unresolved)?;
    assert_eq!(
        json!(receipt)["branches"][0]["calculation"]["value"]["type"],
        "unknown"
    );
    Ok(())
}

#[test]
fn native_calls_share_only_the_fuel_account_and_recheck_output_types() -> Result<()> {
    let mut s = Study::new()?;
    let raw = s.bytes()?;
    let input = s.raw(raw, b"hello")?;
    let check = s.wasm(
        &[("x", raw)],
        None,
        "i32.const 0 i32.const 36 i32.load8_u i32.const 1 i32.eq i32.store8 i64.const 1",
    )?;
    let typed = s.define(
        json!({"type":"format","encoding":"one"}),
        vec![link("validator", check)],
    )?;
    let counter = s.wasm(
        &[("bytes", raw)],
        Some(typed),
        "i32.const 0 i32.const 0 i32.load8_u i32.const 1 i32.add i32.store8 i64.const 1",
    )?;
    let wrong = s.wasm(&[("bytes", raw)], Some(typed), "i64.const 1")?;
    let compare = s.program(
        &[("x", raw)],
        json!({"type":"rule","steps":[
        {"op":"input","name":"x"},{"op":"call","args":[0]},{"op":"call","args":[0]},
        {"op":"equal","left":1,"right":2}]}),
        vec![
            named("function", "1", counter),
            named("function", "2", counter),
        ],
    )?;
    let result = s.derive(counter, &[("bytes", input)])?;
    let invalid = s.derive(wrong, &[("bytes", input)])?;
    let policy = s.permit(&[check, counter, wrong])?;
    let q = s.query(compare, input, policy)?;
    let head = s.db.snapshot_id("first", Default::default())?;
    let run = s.db.compute(head, policy, result, None, 1000)?;
    assert_eq!(json!(run.value)["hex"], "01");
    rejects(
        s.db.compute(head, policy, invalid, None, 1000),
        Problem::InvalidEncoding(typed),
    )?;
    let once = s.grants(Permissions {
        wasm: vec![
            (check, GRANT),
            (
                counter,
                WasmGrant {
                    fuel: run.wasm[&counter].fuel,
                    ..GRANT
                },
            ),
        ],
        ..Default::default()
    })?;
    let after = s.db.snapshot_id("allow once", [head].into())?;
    assert_eq!(
        s.db.compute(after, once, result, None, 1000)?.value,
        run.value
    );
    unresolved(
        &s.db,
        after,
        &Query {
            policy: once,
            ..q.clone()
        },
        Problem::ModuleLimit(counter),
    )?;
    let receipt = checked(&s.db, after, &q, Standing::Supported)?;
    let c = &json!(receipt)["branches"][0]["calculation"];
    assert_eq!(c["wasm"][counter.to_string()]["calls"], 2);
    assert_eq!(c["wasm"][check.to_string()]["calls"], 2);
    Ok(())
}

impl Study {
    /// Assemble test programs from the actual scientific data used by the test.
    pub(super) fn returning(
        &mut self,
        args: &[(&str, Id)],
        output: Option<Id>,
        bytes: &[u8],
        logic: &str,
    ) -> Result<Id> {
        let data = bytes
            .iter()
            .map(|b| format!(r"\{b:02x}"))
            .collect::<String>();
        self.wasm_module(
            args,
            output,
            &format!(
                r#"(module
            (memory (export "memory") 2)
            (data (i32.const 0) "{data}")
            (func (export "nao_alloc") (param i32) (result i32) i32.const 65536)
            (func (export "nao_eval") (param $ptr i32) (param $len i32) (result i64)
                {logic} i64.const {}))"#,
                bytes.len()
            ),
        )
    }
}

#[test]
fn a_recipient_can_test_a_decoder_against_its_exact_source_range() -> Result<()> {
    let mut s = Study::new()?;
    let count = s.count()?;
    let unit = s.unit(count, [1, 1])?;
    let digit = s.digit(count, unit)?;
    let raw = s.bytes()?;
    let check = s.wasm(
        &[("source", raw), ("value", count)],
        None,
        "
        i32.const 0 local.get $ptr i32.load8_u offset=4 i32.const 48 i32.sub
        local.get $ptr i32.load offset=9 i32.eq i32.store8 i64.const 1",
    )?;
    let biased = s.wasm(
        &[("source", raw)],
        Some(count),
        "
        i32.const 0 local.get $ptr i64.load8_u offset=4 i64.const 45 i64.sub i64.store
        i32.const 8 i64.const 1 i64.store i64.const 16",
    )?;
    let source = s.db.blob(b"count=4\n", s.access)?.id;
    let reading = |method| {
        s.put(
            Kind::Occurrence,
            json!({"byte_range":[6,7]}),
            vec![link("interpret", method), link("source-input", source)],
        )
    };
    let honest = reading(digit)?;
    let shifted = reading(biased)?;
    let audit = |id| s.audit(id, check);
    let correct = audit(honest)?;
    let failed = audit(shifted)?;
    let no_authority = s.permit(&[check, biased])?;
    let policy = s.grants(Permissions {
        wasm: vec![(check, GRANT), (biased, GRANT)],
        auditors: vec![check],
        require_audit: true,
        ..Default::default()
    })?;
    let head = s.db.snapshot_id("selectors", Default::default())?;
    let run = |policy, id| s.db.compute(head, policy, id, None, 1000);
    assert_eq!(
        json!(run(no_authority, shifted)?.value)["value"],
        json!([7, 1])
    );
    rejects(
        run(no_authority, correct),
        Problem::UnadmittedAuditor(check),
    )?;
    rejects(run(policy, shifted), Problem::AuditRequired(shifted))?;
    rejects(run(policy, failed), Problem::AuditFailed(shifted))?;
    let c = run(policy, correct)?;
    assert_eq!(json!(c.value)["value"], json!([4, 1]));
    assert_eq!(c.source_reads[&honest].interpreter, Some(digit));
    assert_eq!(c.source_reads[&honest].byte_range, [6, 7]);
    Ok(())
}

#[test]
fn unknowns_keep_the_declared_result_type_across_method_calls() -> Result<()> {
    for (byte, requires, then) in [
        (
            1,
            vec![],
            json!({"op":"choose","condition":1,"yes":0,"no":0}),
        ),
        (0, vec![1], json!({"op":"input","name":"x"})),
        (
            2,
            vec![],
            json!({"op":"choose","condition":1,"yes":0,"no":0}),
        ),
        (2, vec![1], json!({"op":"input","name":"x"})),
    ] {
        let mut study = Study::new()?;
        let raw = study.bytes()?;
        let value = study.raw(raw, b"unclassified")?;
        let test = study.returning(&[("x", raw)], None, &[byte], "")?;
        let method = study.program(
            &[("x", raw)],
            json!({"type":"method","requires":requires,"steps":[
                {"op":"input","name":"x"},{"op":"call","args":[0]},then
            ]}),
            vec![named("function", "1", test), link("result-type", raw)],
        )?;
        let rule = study.program(
            &[("x", raw)],
            json!({"type":"rule","steps":[
                {"op":"input","name":"x"},{"op":"call","args":[0]},{"op":"equal","left":0,"right":1}
            ]}),
            vec![named("function", "1", method)],
        )?;
        let derived = study.derive(method, &[("x", value)])?;
        let policy = study.permit(&[test])?;
        let query = study.query(rule, value, policy)?;
        let via_record = study.query(rule, derived, policy)?;
        let head = study.db.snapshot_id("typed return", Default::default())?;
        if byte == 0 {
            unresolved(&study.db, head, &query, Problem::Prerequisite)?;
            rejects(
                study.db.compute(head, policy, derived, None, 1000),
                Problem::Prerequisite,
            )?;
            continue;
        }
        let result = checked(
            &study.db,
            head,
            &query,
            if byte == 1 {
                Standing::Supported
            } else {
                Standing::Unresolved
            },
        )?;
        let calculation = &json!(result)["branches"][0]["calculation"];
        assert_eq!(
            calculation["value"]["type"],
            if byte == 1 { "truth" } else { "unknown" },
            "{:?}",
            result.open_tasks
        );
        assert_eq!(calculation["wasm"][test.to_string()]["calls"], 1);
        assert_eq!(calculation["sources"][0][0], json!(value));
        let direct = study.db.compute(head, policy, derived, None, 1000)?;
        assert_eq!(
            json!(direct.value)["type"],
            if byte == 1 { "bytes" } else { "unknown" }
        );
        let receipt = checked(&study.db, head, &via_record, result.result.unwrap())?;
        assert_eq!(
            json!(receipt)["branches"][0]["calculation"]["derivations"][derived.to_string()],
            json!(direct.value)
        );
    }
    Ok(())
}

#[test]
fn shared_resource_profiles_can_only_reduce_a_receivers_budget() -> Result<()> {
    use naome_protocol::science::MAX_RESULT_NODES;
    let (mut s, qty, unit) = Study::with_unit([1, 1])?;
    let raw = s.number(unit, 7)?;
    let method = |s: &mut Study, operations: usize, nodes: usize, inner: Option<Id>| -> Result<_> {
        let limits = s.define(
            json!({"type":"resources","operations":operations,"result_nodes":nodes}),
            vec![],
        )?;
        let mut steps = vec![json!({"op":"input","name":"x"})];
        let mut links = vec![link("resources", limits), link("result-type", qty)];
        if let Some(inner) = inner {
            steps.push(json!({"op":"call","args":[0]}));
            links.push(named("function", "1", inner));
        }
        let program = s.program(&[("x", qty)], json!({"type":"method","steps":steps}), links)?;
        Ok((limits, program, s.derive(program, &[("x", raw)])?))
    };
    let (_, generous, initial) = method(&mut s, 100000, MAX_RESULT_NODES, None)?;
    let grant = s.policy(None)?;
    let sample =
        s.db.snapshot_id("weigh the expression", Default::default())?;
    let observed = s.db.compute(sample, grant, initial, None, 1000)?;
    assert_eq!(observed.result_nodes, Some(2)); // saved derivation and return value
    let cost = observed.operations;
    let (profile, exact, enough) = method(&mut s, cost, 2, None)?;
    let (_, _, short) = method(&mut s, cost - 1, 2, None)?;
    let (_, _, none) = method(&mut s, 0, 2, None)?;
    let (_, _, huge) = method(&mut s, 100001, 2, None)?;
    let (_, _, excess) = method(&mut s, cost, MAX_RESULT_NODES + 1, None)?;
    let (_, _, small) = method(&mut s, 100000, 1, None)?;
    let (_, _, outer) = method(&mut s, 99999, 2, Some(exact))?;
    let (_, _, limited) = method(&mut s, cost, 3, Some(generous))?;
    let (_, _, larger) = method(&mut s, cost + 100, 3, Some(generous))?;
    let policy = s.policy(None)?;
    let forbidden = s.policy(Some(profile))?;
    let head = s.db.snapshot_id("agreement", [sample].into())?;
    let peer = Archive::memory()?;
    peer.merge_head(&s.db, head)?;
    for db in [&s.db, &peer] {
        let compute = |arg| db.compute(head, policy, arg, None, 1000);
        let full = compute(enough)?;
        assert_eq!(full.value, observed.value);
        assert_eq!(full.operations, cost);
        assert_eq!(full.result_nodes, Some(2));
        assert!(full.definitions.contains(&profile));
        rejects(
            db.compute(head, forbidden, enough, None, 1000),
            Problem::Unadmitted(profile),
        )?;
        for id in [short, none, outer, limited] {
            rejects(compute(id), Problem::Budget)?;
        }
        for id in [huge, excess, small] {
            rejects(compute(id), Problem::Limit)?;
        }
        let nested = compute(larger)?;
        assert!(nested.operations > cost);
        rejects(
            db.compute(head, policy, larger, None, nested.operations - 1),
            Problem::Budget,
        )?;
        assert_eq!(compute(larger)?, nested);
    }
    Ok(())
}
