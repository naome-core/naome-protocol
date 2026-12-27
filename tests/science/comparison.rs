use super::*;
use ed25519_dalek::SigningKey;
use naome_protocol::{comparison::Comparison, profile::attest};

impl Study {
    pub(super) fn plus(&mut self, quantity: Id) -> Result<Id> {
        self.define(json!({"type":"method","parameters":["total","item"],"steps":[
            {"op":"input","name":"total"},{"op":"input","name":"item"},{"op":"add","left":0,"right":1}
        ]}), vec![named("parameter","total",quantity),named("parameter","item",quantity),link("result-type",quantity)])
    }
}

#[test]
fn signed_metrics_and_two_precommitted_decision_rules_replay_after_exchange() -> Result<()> {
    use naome_protocol::comparison::TrialRejection::{self, *};
    let mut study = Study::new()?;
    let time = study.quantity()?;
    let tick = study.unit(time, [1, 1])?;
    let sequence = study.define(json!({"type":"sequence"}), vec![link("item-type", time)])?;
    let sum = study.plus(time)?;
    let delta = study.define(
        json!({"type":"method","parameters":["candidate","parent"],"steps":[
            {"op":"input","name":"candidate"},{"op":"input","name":"parent"},
            {"op":"constant","value":[0,1]},
            {"op":"fold","sequence":0,"initial":2},{"op":"fold","sequence":1,"initial":2},
            {"op":"subtract","left":4,"right":3}
        ]}),
        vec![
            named("parameter", "candidate", sequence),
            named("parameter", "parent", sequence),
            named("unit", "2", tick),
            named("function", "3", sum),
            named("function", "4", sum),
            link("result-type", time),
        ],
    )?;
    let permissive = study.above(time, tick, 1)?;
    let strict = study.above(time, tick, 4)?;
    // Both programs must receive each arm by name, even when their parameter
    // order differs and the sequences have exactly the same type.
    let mut check = |arm: &str| {
        study.define(
            json!({"type":"rule","parameters":[arm,"candidate"],"steps":[
                {"op":"input","name":arm},{"op":"input","name":"candidate"},
                {"op":"constant","value":0},
                {"op":"fold","sequence":0,"initial":2},{"op":"fold","sequence":1,"initial":2},
                {"op":"greater","left":3,"right":4}
            ]}),
            vec![
                named("parameter", arm, sequence),
                named("parameter", "candidate", sequence),
                named("unit", "2", tick),
                named("function", "3", sum),
                named("function", "4", sum),
            ],
        )
    };
    let slower_parent = check("parent")?;
    let unknown_arm = check("unregistered")?;
    let task = |sample| {
        study.put(
            Kind::Question,
            json!({"measure":"latency"}),
            vec![link("sample", sample)],
        )
    };
    let a = task(study.number(tick, 10)?)?;
    let b = task(study.number(tick, 20)?)?;
    let protected = study.put(
        Kind::Manifest,
        json!({}),
        vec![link("task", a), link("task", b)],
    )?;
    let training = study.put(Kind::Manifest, json!({"set":"train"}), vec![])?;
    let parent = study.put(
        Kind::Model,
        json!({"controller":hex::encode(SigningKey::from_bytes(&[8;32]).verifying_key().to_bytes())}),
        vec![link("training", training)],
    )?;
    let candidate = study.put(
        Kind::Model,
        json!({"controller":hex::encode(SigningKey::from_bytes(&[9;32]).verifying_key().to_bytes())}),
        vec![link("parent", parent), link("training", training)],
    )?;
    let plan = |rule, check: Option<Id>| {
        study.put(Kind::Plan,json!({
        "rule":"defined-study","comparison_budget":1000,"independent_roles":["sample"],"design":"paired latency",
        "schedule":["candidate","parent"],"parents":{"candidate":"parent"},
        "limits":{"candidate":{"runs":2},"parent":{"runs":2}},"use_range":"same task family","reassess_when":"new workload"
    }),vec![named("arm","parent",parent),named("arm","candidate",candidate),link("protected",protected),
        link("comparison",delta),link("criterion",rule)].into_iter().chain(check.map(|id|link("study-check",id))).collect())
    };
    let loose = plan(permissive, None)?;
    let tight = plan(strict, None)?;
    let checked = plan(permissive, Some(slower_parent))?;
    let unbound = plan(permissive, Some(unknown_arm))?;
    let sealed = study.db.snapshot("precommit", Default::default())?;
    let sealed_head = study.db.deposit_manifest(&sealed)?;
    // The local reader can make the admission decision after the precommitment.
    let policy = study.policy(None)?;
    let restricted = study.policy(Some(sum))?;
    let key = SigningKey::from_bytes(&[4; 32]);
    let keys = [key.verifying_key().into()].into();
    let results = json!([{"task":a,"candidate":[1,1],"parent":[5,1]},
                         {"task":b,"candidate":[6,1],"parent":[5,1]}]);
    let trial = |plan, pairs: Value, cost: u64, exposures: u64| -> Result<_> {
        let mut rows = Vec::new();
        for (i, pair) in pairs.as_array().unwrap().iter().enumerate() {
            for arm in ["candidate", "parent"] {
                let runs = if arm == "candidate" && i == 0 {
                    cost - 1
                } else {
                    1
                };
                rows.push(json!({"id":format!("{i}-{arm}"), "task":pair["task"],
                    "arm":arm, "value":pair[arm], "costs":{"runs":runs}}));
            }
        }
        let observation = study.put(
            Kind::Occurrence,
            json!({
                "concealed_until_test":true,"previous_exposures":exposures,"observations":rows
            }),
            vec![link("plan", plan), link("sealed-head", sealed_head)],
        )?;
        let signature = study.db.document(
            &attest(
                observation,
                SCOPE,
                "trial-controller",
                "research-policy",
                &key,
            )?,
            Id::blob(READ_ONLY),
        )?;
        Ok(Comparison {
            plan,
            observation,
            signature,
            sealed_head,
        })
    };
    let trials = [
        (trial(loose, results.clone(), 2, 0)?, true),
        (trial(tight, results.clone(), 2, 0)?, false),
        (trial(checked, results.clone(), 2, 0)?, true),
    ];
    let invalid = [
        trial(loose, results.clone(), 1, 0)?,
        trial(loose, results.clone(), 2, 1)?,
        trial(loose, json!([results[0]]), 2, 0)?,
        trial(loose, json!([results[0], results[0]]), 2, 0)?,
        trial(loose, json!([results[1], results[0]]), 2, 0)?,
        trial(
            loose,
            json!([results[0],{"task":b,"candidate":"quick","parent":[5,1]}]),
            2,
            0,
        )?,
        trial(unbound, results.clone(), 2, 0)?,
    ];
    let current = study.db.snapshot("trial reports", [sealed_head].into())?;
    let expected = [
        TrialBudgetMismatch,
        ProtectedTaskExposure,
        IncompletePairedResults,
        InvalidTrialPair { index: 1, task: b },
        InvalidTrialPair { index: 0, task: a },
    ];
    for (request, rejection) in invalid.iter().zip(expected) {
        let error = study
            .db
            .compare_with_policy(&current, request, &keys, policy)
            .unwrap_err();
        assert_eq!(error.downcast_ref::<TrialRejection>(), Some(&rejection));
        #[cfg(feature = "cli")]
        {
            let report = naome_protocol::cli::error_report(&error);
            assert_eq!(report["code"], json!(rejection)["code"]);
            if let InvalidTrialPair { index, task } = rejection {
                assert_eq!(report["index"], index);
                assert_eq!(report["task"], json!(task));
            }
        }
    }
    let error = study
        .db
        .compare_with_policy(&current, &invalid[5], &keys, policy)
        .unwrap_err();
    assert_eq!(error.downcast_ref::<Problem>(), Some(&Problem::Invalid));
    let error = study
        .db
        .compare_with_policy(&current, &invalid[6], &keys, policy)
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<Problem>(),
        Some(&Problem::Incompatible)
    );
    for (request, expected) in trials {
        assert!(
            study
                .db
                .compare_with_policy(&current, &request, &keys, Id::blob(b"no policy"))
                .is_err()
        );
        assert_eq!(
            study
                .db
                .compare_with_policy(&current, &request, &keys, restricted)
                .unwrap_err()
                .downcast::<Problem>()?,
            Problem::Unadmitted(sum)
        );
        let id = study
            .db
            .compare_with_policy(&current, &request, &keys, policy)?;
        let issued = study.db.snapshot("decision", [current.id()?].into())?;
        let result = study.db.read(&issued, id, "read")?;
        assert_eq!(result.field::<bool>("criterion_met")?, expected);
        assert_eq!(
            result.fields["calculation"]["value"]["value"],
            json!([3, 1])
        );
        assert_eq!(result.one("parent")?, parent);
        assert_eq!(result.one("policy")?, policy);
        let mut peer = Archive::memory()?;
        let head = peer.import_trusted_bundle(&study.db.export(&issued, "read")?)?;
        assert_eq!(
            peer.compare_with_policy(&peer.head(head)?, &request, &keys, policy)?,
            id
        );
        assert!(peer.resolve_head(head, id, "train").is_err());
    }
    Ok(())
}

#[test]
fn independent_studies_can_choose_between_three_methods_with_unequal_and_repeated_observations()
-> Result<()> {
    use naome_protocol::{
        comparison::TrialRejection::{self, *},
        profile::PublicKey,
    };
    let mut study = Study::new()?;
    let owner = SigningKey::from_bytes(&[7; 32]);
    study.author = study
        .db
        .blob(
            PublicKey::from(owner.verifying_key())
                .to_string()
                .as_bytes(),
            study.access,
        )?
        .id;
    let raw = study.define(json!({"type":"bytes"}), vec![])?;
    let args = [("study", raw)];
    // Count exact row ID keys in this fixed study grammar.
    let check=study.wasm(&args,None,"
        (local $i i32) (local $n i32)
        i32.const 4 local.set $i
        (loop $rows
            local.get $i local.get $ptr i32.add i32.load i32.const 0x22646922 i32.eq
            local.get $n i32.add local.set $n
            local.get $i i32.const 1 i32.add local.tee $i i32.const 4 i32.add local.get $len i32.le_u br_if $rows)
        i32.const 0 local.get $n i32.const 4 i32.eq i32.store8 i64.const 1")?;
    let choose = study.returning(
        &args,
        Some(raw),
        br#"{"selected":["alternate","short"],"result":{"paths":2,"n":18446744073709551617,"metadata":{"$serde_json::private::Number":"42"}}}"#,
        "",
    )?;
    let decline = study.returning(
        &args,
        Some(raw),
        br#"{"selected":[],"result":"unsettled"}"#,
        "",
    )?;
    let raw_input = [("x", raw)];
    let base = study.wasm(&raw_input, Some(raw), "i64.const 0")?;
    let short = study.wasm(&raw_input, Some(raw), "i64.const 1")?;
    let alternate = study.wasm(&raw_input, Some(raw), "i64.const 2")?;
    let task = |sample| {
        study.put(
            Kind::Question,
            json!({"measure":"complexity"}),
            vec![link("sample", sample)],
        )
    };
    let a = task(study.db.blob(b"one", study.access)?.id)?;
    let b = task(study.db.blob(b"two", study.access)?.id)?;
    let c = task(study.db.blob(b"three", study.access)?.id)?;
    let protected = study.put(
        Kind::Manifest,
        json!({}),
        vec![link("task", a), link("task", b), link("task", c)],
    )?;
    let plan = |comparison, protected| {
        study.put(Kind::Plan,json!({
        "rule":"defined-study","limits":{"base":{"ticks":11},"short":{"ticks":8},"alternate":{"ticks":2}},
        "independent_roles":["sample"],"use_range":"test family","reassess_when":"new method",
        "design":{"study":"parallel groups","rows":4},"comparison_budget":5000
    }),vec![named("arm","base",base),named("arm","short",short),named("arm","alternate",alternate),
        link("comparison",comparison),link("study-check",check),link("protected",protected)])
    };
    let open = plan(choose, protected)?;
    let strict = plan(decline, protected)?;
    let exposed = task(study.source)?;
    let hidden = study.put(Kind::Manifest, json!({}), vec![link("task", exposed)])?;
    let contaminated = plan(choose, hidden)?;
    let sealed = study.db.snapshot("registered", Default::default())?;
    let sealed_head = study.db.deposit_manifest(&sealed)?;
    let grants = study.permit(&[check, choose, decline])?;
    let restricted = study.permit(&[check])?;
    let signer = SigningKey::from_bytes(&[4; 32]);
    let keys = [signer.verifying_key().into()].into();
    let row = |id, task, arm, ticks| json!({"id":id,"task":task,"arm":arm,"costs":{"ticks":ticks},"value":{"complexity":[ticks,1]}});
    let log = vec![
        row("0", a, "base", 10),
        row("1", b, "short", 4),
        row("2", b, "short", 3),
        row("3", c, "alternate", 2),
    ];
    let trial = |plan, observations: &[Value], key: &SigningKey| -> Result<_> {
        let observation = study.put(
            Kind::Occurrence,
            json!({
                "concealed_until_test":true,"previous_exposures":0,"observations":observations
            }),
            vec![link("plan", plan), link("sealed-head", sealed_head)],
        )?;
        let signature = study.db.document(
            &attest(
                observation,
                SCOPE,
                "trial-controller",
                "research-policy",
                key,
            )?,
            study.access,
        )?;
        Ok(Comparison {
            plan,
            observation,
            signature,
            sealed_head,
        })
    };
    let good = trial(open, &log, &signer)?;
    let no = trial(strict, &log, &signer)?;
    let owner_signed = trial(open, &log, &owner)?;
    let leaked = trial(contaminated, &log, &signer)?;
    let mut repeated = log.clone();
    repeated[2] = log[1].clone();
    let mut expensive = log.clone();
    expensive[2]["costs"]["ticks"] = json!(5);
    let mut omitted = log.clone();
    omitted[3] = row("3", c, "base", 1);
    let mut extra = log.clone();
    extra[0]["task"] = json!(exposed);
    let invalid = [
        (
            trial(open, &repeated, &signer)?,
            InvalidStudyObservation { index: 2 },
        ),
        (trial(open, &expensive, &signer)?, TrialBudgetMismatch),
        (trial(open, &log[..3], &signer)?, IncompleteStudy),
        (trial(open, &omitted, &signer)?, InvalidStudySelection),
        (
            trial(open, &extra, &signer)?,
            InvalidStudyObservation { index: 0 },
        ),
    ];
    let current = study.db.snapshot("study", [sealed_head].into())?;
    let decide = |request: &Comparison| {
        study
            .db
            .compare_with_policy(&current, request, &keys, grants)
    };
    for (request, reason) in invalid {
        assert_eq!(
            decide(&request).unwrap_err().downcast::<TrialRejection>()?,
            reason
        );
    }
    assert!(
        decide(&leaked)
            .unwrap_err()
            .to_string()
            .contains("shared training and protected sample")
    );
    assert_eq!(
        study
            .db
            .compare_with_policy(
                &current,
                &owner_signed,
                &[owner.verifying_key().into()].into(),
                grants
            )
            .unwrap_err()
            .downcast::<TrialRejection>()?,
        TrialControlNotIndependent
    );
    assert_eq!(
        study
            .db
            .compare_with_policy(&current, &good, &keys, restricted)
            .unwrap_err()
            .downcast::<Problem>()?,
        Problem::UnapprovedModule(choose)
    );
    assert!(
        study
            .db
            .compare_with_policy(&current, &good, &keys, Id::blob(b"no policy"))
            .is_err()
    );
    let id = decide(&good)?;
    let negative = decide(&no)?;
    let issued = study.db.snapshot("decisions", [current.id()?].into())?;
    let decision = study.db.read(&issued, id, "read")?;
    assert_eq!(decision.fields["observations"], 4);
    assert_eq!(decision.fields["tested"], 3);
    assert_eq!(decision.kind, Kind::Derivation);
    assert!(decision.roles("selected").eq([alternate, short]));
    assert_eq!(
        decision.fields["result"],
        json!({
            "paths":2, "n":18446744073709551617_u128, "metadata":{"$serde_json::private::Number":"42"}
        })
    );
    assert_eq!(
        study.db.read(&issued, negative, "read")?.fields["result"],
        "unsettled"
    );
    let mut recipient = Archive::memory()?;
    let head = recipient.import_trusted_bundle(&study.db.export(&issued, "read")?)?;
    assert_eq!(
        recipient.compare_with_policy(&recipient.head(head)?, &good, &keys, grants)?,
        id
    );
    assert!(recipient.resolve_head(head, id, "train").is_err());
    Ok(())
}

impl Study {
    /// A lab-defined scoring rule. The protocol does not interpret the labels.
    fn trial_counts(&mut self, gain: i64) -> Result<(Id, Id)> {
        let dim = self.define(json!({"type":"dimension","powers":[]}), vec![])?;
        let n = self.define(json!({"type":"quantity"}), vec![link("dimension", dim)])?;
        let one = self.unit(n, [1, 1])?;
        let grade = self.define(json!({"type":"vocabulary","terms":["pass","miss"]}), vec![])?;
        let series = self.define(json!({"type":"sequence"}), vec![link("item-type", grade)])?;
        let totals = self.define(
            json!({"type":"datatype","constructors":{"counts":["n","n","n"]}}),
            vec![named("component-type", "n", n)],
        )?;
        let increment = self.define(json!({"type":"method","parameters":["sum","item"],"steps":[
            {"op":"input","name":"sum"},{"op":"input","name":"item"},{"op":"symbol","term":"pass"},
            {"op":"equal","left":1,"right":2},{"op":"constant","value":1},
            {"op":"add","left":0,"right":4},{"op":"choose","condition":3,"yes":5,"no":0}
        ]}),vec![named("parameter","sum",n),named("parameter","item",grade),
            named("vocabulary","2",grade),named("unit","4",one),link("result-type",n)])?;
        let regression = self.define(
            json!({"type":"method","parameters":["sum","x","y"],"steps":[
                {"op":"input","name":"sum"},{"op":"input","name":"x"},{"op":"input","name":"y"},
                {"op":"symbol","term":"miss"},{"op":"equal","left":1,"right":3},
                {"op":"call","args":[0,2]},{"op":"choose","condition":4,"yes":5,"no":0}
            ]}),
            vec![
                named("parameter", "sum", n),
                named("parameter", "x", grade),
                named("parameter", "y", grade),
                named("vocabulary", "3", grade),
                named("function", "5", increment),
                link("result-type", n),
            ],
        )?;
        let collect = self.define(
            json!({"type":"evaluator","parameters":["a","b","loss"],
            "cases":[{"when":["a","b","loss"],"then":["counts","a","b","loss"]}]}),
            vec![
                named("parameter", "a", n),
                named("parameter", "b", n),
                named("parameter", "loss", n),
                link("result-type", totals),
            ],
        )?;
        let metric = self.define(
            json!({"type":"method","parameters":["A","B"],"steps":[
                {"op":"input","name":"A"},{"op":"input","name":"B"},{"op":"constant","value":0},
                {"op":"fold","sequence":0,"initial":2},{"op":"fold","sequence":1,"initial":2},
                {"op":"fold","sequence":0,"aligned":[1],"initial":2},{"op":"call","args":[3,4,5]}
            ]}),
            vec![
                named("parameter", "A", series),
                named("parameter", "B", series),
                named("unit", "2", one),
                named("function", "3", increment),
                named("function", "4", increment),
                named("function", "5", regression),
                named("function", "6", collect),
                link("result-type", totals),
            ],
        )?;
        let improves = self.define(json!({"type":"rule","parameters":["x","y"],"steps":[
            {"op":"input","name":"x"},{"op":"input","name":"y"},{"op":"subtract","left":0,"right":1},
            {"op":"constant","value":gain.max(1)-1},{"op":"greater","left":2,"right":3}
        ]}),vec![named("parameter","x",n),named("parameter","y",n),named("unit","3",one)])?;
        let criterion = self.define(
            json!({"type":"evaluator","parameters":["metric"],"cases":[
                {"when":[["counts","x","y","_"]],"then":{"call":"better","args":["x","y"]}}
            ]}),
            vec![
                named("parameter", "metric", totals),
                named("function", "better", improves),
            ],
        )?;
        Ok((metric, criterion))
    }
}

#[test]
fn scheduled_successor_studies_count_regressions_and_check_lineage_beyond_1024() -> Result<()> {
    use naome_protocol::comparison::TrialRejection::{self, *};
    let mut study = Study::new()?;
    let (method, criterion) = study.trial_counts(2)?;
    let train = study.put(Kind::Manifest, json!({}), vec![])?;
    let model = |seed, parent: Option<Id>| {
        let owner = SigningKey::from_bytes(&[seed; 32]).verifying_key();
        study.put(
            Kind::Model,
            json!({"controller":hex::encode(owner.to_bytes())}),
            [link("training", train)]
                .into_iter()
                .chain(parent.map(|id| link("parent", id)))
                .collect(),
        )
    };
    let parent = model(6, None)?;
    let child = model(7, Some(parent))?;
    let unrelated = model(8, None)?;
    let tasks = (0..1025)
        .map(|i| {
            study.put(
                Kind::Question,
                json!({"i":i}),
                vec![link("sample", study.source)],
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let plan = |n, arm, rule| -> Result<_> {
        let held = study.put(
            Kind::Manifest,
            json!({}),
            tasks[..n].iter().map(|&id| link("task", id)).collect(),
        )?;
        study.put(Kind::Plan,json!({"rule":rule,"design":{},"schedule":["B","A"],"parents":{"A":"B"},
            "limits":{"A":{"runs":n},"B":{"runs":n}},"comparison_budget":100000,
            "independent_roles":["sample"],"use_range":"trial only","reassess_when":"new training"}),
            vec![named("arm","A",arm),named("arm","B",parent),link("protected",held),
                 link("comparison",method),link("criterion",criterion)])
    };
    let plans = [
        plan(1024, child, "defined-study")?,
        plan(1025, child, "defined-study")?,
    ];
    let wrong = [
        plan(4, unrelated, "defined-study")?,
        plan(4, child, "paired-count")?,
        plan(4, child, "defined-comparison")?,
    ];
    let sealed = study.db.snapshot("sealed", Default::default())?;
    let sealed_head = study.db.deposit_manifest(&sealed)?;
    let key = SigningKey::from_bytes(&[33; 32]);
    let keys = [key.verifying_key().into()].into();
    let policy = study.policy(None)?;
    let trial = |plan, n| -> Result<_> {
        let mut rows = Vec::new();
        for (i, &task) in tasks[..n].iter().enumerate() {
            for (arm, win) in [("B", i % 4 == 0), ("A", i % 4 != 0)] {
                rows.push(
                    json!({"id":format!("{i}-{arm}"),"task":task,"arm":arm,"costs":{"runs":1},
                    "value":if win {"pass"} else {"miss"}}),
                );
            }
        }
        let observation = study.put(
            Kind::Occurrence,
            json!({"concealed_until_test":true,
            "previous_exposures":0,"observations":rows}),
            vec![link("plan", plan), link("sealed-head", sealed_head)],
        )?;
        let signature = study.db.document(
            &attest(
                observation,
                SCOPE,
                "trial-controller",
                "research-policy",
                &key,
            )?,
            study.access,
        )?;
        Ok(Comparison {
            plan,
            observation,
            signature,
            sealed_head,
        })
    };
    let trials = [trial(plans[0], 1024)?, trial(plans[1], 1025)?];
    let invalid = wrong.map(|plan| trial(plan, 4).unwrap());
    let current = study.db.snapshot("completed", [sealed_head].into())?;
    let mut peer = Archive::memory()?;
    peer.import_trusted_bundle(&study.db.export(&current, "read")?)?;
    for db in [&study.db, &peer] {
        let view = db.head(current.id()?)?;
        let run = |request| db.compare_with_policy(&view, request, &keys, policy);
        for (request, reason) in invalid.iter().zip([
            TrialPairingMismatch,
            TrialProtocolMismatch,
            TrialProtocolMismatch,
        ]) {
            assert_eq!(
                run(request).unwrap_err().downcast::<TrialRejection>()?,
                reason
            );
        }
        for (request, n) in trials.iter().zip([1024usize, 1025]) {
            let id = run(request)?;
            let result = db.read(&db.snapshot("checked", Default::default())?, id, "read")?;
            let counts = &result.fields["calculation"]["value"]["args"];
            assert_eq!(result.fields["tested"], n);
            assert_eq!(result.one("parent")?, parent);
            assert_eq!(result.fields["criterion_met"], true);
            let regressions = n.div_ceil(4);
            for (i, expected) in [n - regressions, regressions, regressions]
                .into_iter()
                .enumerate()
            {
                assert_eq!(counts[i]["value"], json!([expected, 1]));
            }
        }
    }
    Ok(())
}
