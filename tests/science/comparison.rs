use super::*;
use ed25519_dalek::SigningKey;
use naome_protocol::comparison::ComparisonRule::DefinedStudy;
use naome_protocol::{comparison::Comparison, profile::attest};

#[test]
fn named_readings_can_disagree_without_an_experimental_design() -> Result<()> {
    use naome_protocol::comparison::{ComparisonRule::EvidenceComparison, TrialRejection};
    use naome_protocol::profile::PublicKey;
    let mut study = Study::new()?;
    let vocabulary = study.define(
        json!({"type":"vocabulary","terms":["east","west","disputed"]}),
        vec![],
    )?;
    let method = study.define(
        json!({"type":"method","parameters":["inscription","copy"],"steps":[
            {"op":"input","name":"inscription"},{"op":"input","name":"copy"},
            {"op":"equal","left":0,"right":1},{"op":"symbol","term":"disputed"},
            {"op":"choose","condition":2,"yes":0,"no":3}
        ]}),
        vec![
            named("parameter", "copy", vocabulary),
            named("parameter", "inscription", vocabulary),
            named("vocabulary", "3", vocabulary),
            link("result-type", vocabulary),
        ],
    )?;
    let register = |budget| {
        study.put(Kind::Plan,
        json!({"rule":"evidence-comparison","comparison_budget":budget,"design":{"corpus":"inscriptions"}}),
        vec![link("comparison",method)])
    };
    let plan = register(1000)?;
    let small = register(1)?;
    let misbound = study.put(
        Kind::Plan,
        json!({"rule":"evidence-comparison","comparison_budget":1000}),
        vec![named("comparison", "selected", method)],
    )?;
    let mixed = study.put(
        Kind::Plan,
        json!({"rule":"evidence-comparison","comparison_budget":1000,"schedule":["copy"]}),
        vec![link("comparison", method)],
    )?;
    // Both readings have the same schema. The validator takes the copy
    // first, but the metric must return the original inscription.
    let checker = study.program(
        &[("copy", vocabulary), ("inscription", vocabulary)],
        json!({"type":"rule","steps":[{"op":"input","name":"copy"},
            {"op":"input","name":"inscription"},{"op":"equal","left":0,"right":1},
            {"op":"not","input":2}]}),
        vec![],
    )?;
    let original = study.program(
        &[("inscription", vocabulary), ("copy", vocabulary)],
        json!({"type":"method","steps":[{"op":"input","name":"inscription"},
            {"op":"input","name":"copy"},{"op":"equal","left":0,"right":1},
            {"op":"choose","condition":2,"yes":1,"no":0}]}),
        vec![link("result-type", vocabulary)],
    )?;
    let mut classify = |open| {
        let mut steps = json!([{"op":"input","name":"reading"},{"op":"symbol","term":"east"},
            {"op":"equal","left":0,"right":1}]);
        if open {
            steps
                .as_array_mut()
                .unwrap()
                .push(json!({"op":"decide","when":2,"support":2,"refute":2}));
        }
        study.program(
            &[("reading", vocabulary)],
            json!({"type":"rule","steps":steps}),
            vec![named("vocabulary", "1", vocabulary)],
        )
    };
    let criterion = classify(false)?;
    let inconclusive = classify(true)?;
    let profile = |criterion| {
        study.put(
            Kind::Plan,
            json!({"rule":"evidence-comparison","comparison_budget":1000}),
            vec![
                link("comparison", original),
                link("study-check", checker),
                link("criterion", criterion),
            ],
        )
    };
    let checked = profile(criterion)?;
    let undecided = profile(inconclusive)?;
    let wrong = profile(checker)?;
    let sealed = study.db.snapshot("register", Default::default())?;
    let sealed_head = study.db.deposit_manifest(&sealed)?;
    let policy = study.policy(None)?;
    let restricted = study.policy(Some(method))?;
    let excluded = [study.policy(Some(checker))?, study.policy(Some(criterion))?];
    let key = SigningKey::from_bytes(&[18; 32]);
    let signer = PublicKey::from(key.verifying_key());
    let keys = [signer].into();
    let record = |text: &str| {
        let source = study.db.blob(text.as_bytes(), study.access)?.id;
        study.typed_reading(vocabulary, source, json!({"value":text}))
    };
    let east = record("east")?;
    let west = record("west")?;
    let sign = |plan, args: &[(&str, Id)], role| -> Result<_> {
        let mut edges = vec![link("plan", plan), link("sealed-head", sealed_head)];
        edges.extend(args.iter().map(|&(name, id)| named("input", name, id)));
        let observation = study.put(Kind::Occurrence, json!({}), edges)?;
        let signature = study.db.document(
            &attest(observation, SCOPE, role, "research-policy", &key)?,
            study.access,
        )?;
        Ok(Comparison {
            plan,
            sealed_head,
            observation,
            signature,
        })
    };
    let witness = "comparison-witness";
    let differing = [("copy", west), ("inscription", east)];
    let request = sign(plan, &differing, witness)?;
    let cases = [
        (sign(checked, &differing, witness)?, "east", json!(true)),
        (
            sign(checked, &[("inscription", west), ("copy", east)], witness)?,
            "west",
            json!(false),
        ),
        (sign(undecided, &differing, witness)?, "east", Value::Null),
    ];
    let invalid_report = sign(checked, &[("copy", east), ("inscription", east)], witness)?;
    let invalid_criterion = sign(wrong, &differing, witness)?;
    let agreement = sign(plan, &[("copy", east), ("inscription", east)], witness)?;
    let short = sign(small, &differing, witness)?;
    let other_role = sign(plan, &differing, "trial-controller")?;
    let wrong_shape = [
        sign(misbound, &differing, witness)?,
        sign(mixed, &differing, witness)?,
        sign(plan, &[("", east), ("copy", west)], witness)?,
    ];
    let invalid = [
        sign(plan, &[("copy", east)], witness)?,
        sign(plan, &[("copy", west), ("copy", east)], witness)?,
        sign(
            plan,
            &[("copy", east), ("inscription", west), ("extra", east)],
            witness,
        )?,
    ];
    let view = study.db.snapshot("signed readings", [sealed_head].into())?;
    // The chosen plan and readings remain intact. Even omitting a different
    // plan breaks coverage of the sealed inventory for either use of the cut.
    let mut members = view.objects.clone();
    assert!(members.remove(&misbound));
    let partial = study
        .db
        .seal_members("partial", Default::default(), members)?;
    assert_eq!(
        study
            .db
            .compare_registered(&partial, &request, &keys, policy, EvidenceComparison)
            .unwrap_err()
            .downcast::<TrialRejection>()?,
        TrialRejection::InvalidPrecommitment
    );
    let mut review = support::review_request(sealed_head, partial.id()?, policy, vec![]);
    assert!(study.db.review_evidence(&review).is_err());
    review.horizon = view.id()?;
    assert!(study.db.review_evidence(&review)?.rows.is_empty());
    let run = |req: &Comparison, grant| {
        study
            .db
            .compare_registered(&view, req, &keys, grant, EvidenceComparison)
    };
    let before = study.db.status()?.pending_objects;
    assert_eq!(
        study
            .db
            .compare_registered(&view, &request, &keys, policy, DefinedStudy)
            .unwrap_err()
            .downcast::<TrialRejection>()?,
        TrialRejection::TrialProtocolMismatch
    );
    for bad in &invalid {
        assert_eq!(
            run(bad, policy).unwrap_err().downcast::<Problem>()?,
            Problem::Invalid
        );
    }
    for bad in &wrong_shape {
        assert_eq!(
            run(bad, policy).unwrap_err().downcast::<TrialRejection>()?,
            TrialRejection::TrialProtocolMismatch
        );
    }
    assert_eq!(
        run(&other_role, policy)
            .unwrap_err()
            .downcast::<TrialRejection>()?,
        TrialRejection::UntrustedTrialController
    );
    assert_eq!(
        run(&short, policy).unwrap_err().downcast::<Problem>()?,
        Problem::Budget
    );
    assert_eq!(
        run(&request, restricted)
            .unwrap_err()
            .downcast::<Problem>()?,
        Problem::Unadmitted(method)
    );
    for (grant, required) in excluded.into_iter().zip([checker, criterion]) {
        assert_eq!(
            run(&cases[0].0, grant).unwrap_err().downcast::<Problem>()?,
            Problem::Unadmitted(required)
        );
    }
    assert_eq!(
        run(&invalid_report, policy)
            .unwrap_err()
            .downcast::<TrialRejection>()?,
        TrialRejection::IncompleteStudy
    );
    assert_eq!(
        run(&invalid_criterion, policy)
            .unwrap_err()
            .downcast::<Problem>()?,
        Problem::Incompatible
    );
    assert_eq!(study.db.status()?.pending_objects, before);
    let decisions = cases
        .iter()
        .map(|(req, _, _)| run(req, policy))
        .collect::<Result<Vec<_>>>()?;
    let id = run(&request, policy)?;
    let same = run(&agreement, policy)?;
    let results = study.db.snapshot("comparisons", [view.id()?].into())?;
    let result = study.db.read(&results, id, "read")?;
    assert_eq!(
        result.fields["calculation"]["value"],
        json!({"type":"symbol","vocabulary":vocabulary,"term":"disputed"})
    );
    assert_eq!(
        study.db.read(&results, same, "read")?.fields["calculation"]["value"]["term"],
        "east"
    );
    assert_eq!(
        result.fields["calculation"]["sources"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(result.one("assessment-evidence")?, request.observation);
    assert_eq!(result.one("signature")?, request.signature);
    assert_eq!(result.one("policy")?, policy);
    assert!(!result.fields.contains_key("criterion_met"));
    let audit = support::audit_grant(&study.db)?;
    let copy = study.db.document(&result, audit)?;
    let published = study
        .db
        .snapshot("reissued", [results.id()?].into())?
        .id()?;
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("signed.nao");
    let peer = Archive::open(&db)?;
    peer.merge_head(&study.db, published)?;
    assert!(peer.resolve(published, copy, "audit").is_err());
    for ((req, value, decision), result_id) in cases.iter().zip(decisions) {
        let recomputed = peer.compare_registered(
            &peer.head(published)?,
            req,
            &keys,
            policy,
            EvidenceComparison,
        )?;
        assert_eq!(recomputed, result_id);
        let record = peer.read(published, result_id, "read")?;
        assert_eq!(record.one("comparison")?, original);
        assert_eq!(record.one("study-check")?, checker);
        assert_eq!(
            record.one("criterion")?,
            if decision.is_null() {
                inconclusive
            } else {
                criterion
            }
        );
        assert_eq!(record.fields.get("criterion_met"), Some(decision));
        assert_eq!(record.fields["calculation"]["value"]["term"], *value);
        assert_eq!(
            record.fields["calculation"]["sources"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert!(!record.fields.contains_key("independent_roles"));
        #[cfg(feature = "cli")]
        {
            let cli = support::cli::Cli(&db, dir.path());
            let args = [
                "compare",
                &published.to_string(),
                "-",
                &signer.to_string(),
                "--policy",
                &policy.to_string(),
                "--rule",
                "evidence-comparison",
            ];
            assert_eq!(
                support::cli::data(&cli.stdin(&args, &serde_json::to_vec(req)?)?)?,
                json!(result_id)
            );
        }
    }
    assert_eq!(
        peer.compare_registered(
            &peer.head(published)?,
            &request,
            &keys,
            policy,
            EvidenceComparison
        )?,
        id
    );
    #[cfg(feature = "cli")]
    {
        let cli = support::cli::Cli(&db, dir.path());
        let head = published.to_string();
        let signer = signer.to_string();
        let policy = policy.to_string();
        let mut args = vec!["compare", &head, "-", &signer, "--policy", &policy];
        let bytes = serde_json::to_vec(&request)?;
        let issue = support::cli::failure(&cli.stdin(&args, &bytes)?)?;
        assert_eq!(issue["code"], "trial_protocol_mismatch");
        args.extend(["--rule", "evidence-comparison"]);
        assert_eq!(support::cli::data(&cli.stdin(&args, &bytes)?)?, json!(id));
    }
    peer.withdraw(Id::blob(b"west"))?;
    assert!(
        peer.compare_registered(
            &peer.head(published)?,
            &request,
            &keys,
            policy,
            EvidenceComparison
        )
        .is_err()
    );
    Ok(())
}

impl Study {
    pub(super) fn signed_trial(
        &self,
        plan: Id,
        sealed_head: Id,
        rows: &[Value],
        exposures: u64,
        key: &SigningKey,
    ) -> Result<Comparison> {
        let observation = self.put(
            Kind::Occurrence,
            json!({
                "concealed_until_test":true,"previous_exposures":exposures,"observations":rows
            }),
            vec![link("plan", plan), link("sealed-head", sealed_head)],
        )?;
        let signature = self.db.document(
            &attest(
                observation,
                SCOPE,
                "trial-controller",
                "research-policy",
                key,
            )?,
            self.access,
        )?;
        Ok(Comparison {
            plan,
            observation,
            signature,
            sealed_head,
        })
    }

    pub(super) fn plus(&mut self, quantity: Id) -> Result<Id> {
        self.program(&[("total", quantity), ("item", quantity)], json!({"type":"method","steps":[
            {"op":"input","name":"total"},{"op":"input","name":"item"},{"op":"add","left":0,"right":1}
        ]}), vec![link("result-type",quantity)])
    }
}

#[test]
fn signed_metrics_and_two_precommitted_decision_rules_replay_after_exchange() -> Result<()> {
    use naome_protocol::comparison::TrialRejection::{self, *};
    let mut study = Study::new()?;
    let time = study.quantity()?;
    let tick = study.unit(time, [1, 1])?;
    let sequence = study.sequence(time)?;
    let sum = study.plus(time)?;
    let delta = study.program(
        &[("candidate", sequence), ("parent", sequence)],
        json!({"type":"method","steps":[
            {"op":"input","name":"candidate"},{"op":"input","name":"parent"},
            {"op":"constant","value":[0,1]},
            {"op":"fold","sequence":0,"initial":2},{"op":"fold","sequence":1,"initial":2},
            {"op":"subtract","left":4,"right":3}
        ]}),
        vec![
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
    let mut check = |arm: &str, unknown: bool| {
        let mut steps = json!([
            {"op":"input","name":arm},{"op":"input","name":"candidate"},
            {"op":"constant","value":0},
            {"op":"fold","sequence":0,"initial":2},{"op":"fold","sequence":1,"initial":2},
            {"op":"greater","left":3,"right":4}
        ]);
        if unknown {
            steps
                .as_array_mut()
                .unwrap()
                .push(json!({"op":"decide","when":5,"support":5,"refute":5}));
        }
        study.define(
            json!({"type":"rule","parameters":[arm,"candidate"],"steps":steps}),
            vec![
                named("parameter", arm, sequence),
                named("parameter", "candidate", sequence),
                named("unit", "2", tick),
                named("function", "3", sum),
                named("function", "4", sum),
            ],
        )
    };
    let slower_parent = check("parent", false)?;
    let undecided = check("parent", true)?;
    let unknown_arm = check("unregistered", false)?;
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
    let parent = support::study_arm(&study.db, 8, vec![])?;
    let candidate = support::study_arm(&study.db, 9, vec![link("method", parent)])?;
    let trigger = study.above(time, tick, 20)?;
    let plan = |rule, check: Option<Id>| {
        study.put(Kind::Plan,json!({
        "rule":"defined-study","comparison_budget":1000,"independent_roles":["sample"],"design":"paired latency",
        "schedule":["candidate","parent"],
        "limits":{"candidate":{"runs":2},"parent":{"runs":2}},"use_range":"same task family","reassess_when":"more than twenty ticks"
    }),vec![named("arm","parent",parent),named("arm","candidate",candidate),link("protected",protected),
        link("comparison",delta),link("criterion",rule)].into_iter().chain(check.map(|id|link("study-check",id)))
        .chain(check.map(|_|named("trigger","reassess_when",trigger))).collect())
    };
    let loose = plan(permissive, None)?;
    let tight = plan(strict, None)?;
    let checked = plan(permissive, Some(slower_parent))?;
    let inconclusive = plan(permissive, Some(undecided))?;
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
        study.signed_trial(plan, sealed_head, &rows, exposures, &key)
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
        trial(inconclusive, results.clone(), 2, 0)?,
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
            .compare_registered(&current, request, &keys, policy, DefinedStudy)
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
        .compare_registered(&current, &invalid[5], &keys, policy, DefinedStudy)
        .unwrap_err();
    assert_eq!(error.downcast_ref::<Problem>(), Some(&Problem::Invalid));
    let error = study
        .db
        .compare_registered(&current, &invalid[6], &keys, policy, DefinedStudy)
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<Problem>(),
        Some(&Problem::Incompatible)
    );
    let error = study
        .db
        .compare_registered(&current, &invalid[7], &keys, policy, DefinedStudy)
        .unwrap_err();
    assert_eq!(
        error.downcast_ref::<TrialRejection>(),
        Some(&IncompleteStudy),
        "{error:?}"
    );
    for (request, expected) in trials {
        assert!(
            study
                .db
                .compare_registered(
                    &current,
                    &request,
                    &keys,
                    Id::blob(b"no policy"),
                    DefinedStudy
                )
                .is_err()
        );
        assert_eq!(
            study
                .db
                .compare_registered(&current, &request, &keys, restricted, DefinedStudy)
                .unwrap_err()
                .downcast::<Problem>()?,
            Problem::Unadmitted(sum)
        );
        let id = study
            .db
            .compare_registered(&current, &request, &keys, policy, DefinedStudy)?;
        let issued = study.db.snapshot("decision", [current.id()?].into())?;
        let result = study.db.read(&issued, id, "read")?;
        assert_eq!(result.field::<bool>("criterion_met")?, expected);
        assert_eq!(
            result.fields["calculation"]["value"]["value"],
            json!([3, 1])
        );
        assert!(result.roles("parent").next().is_none());
        if request.plan == checked {
            assert_eq!(result.one("trigger")?, trigger);
            let fresh = study.number(tick, 21)?;
            let pin = study.db.snapshot_id("recheck", [issued.id()?].into())?;
            let step = naome_protocol::investigation::ResearchStep::Check {
                plan: checked,
                trigger: "reassess_when".into(),
                inputs: [("x".into(), fresh)].into(),
            };
            let (_, events) = rounds::transfer(&study.db, pin, policy, &step, 10000)?;
            assert_eq!(
                json!(events.events[0].finding)["calculation"]["value"]["value"],
                true
            );
        }
        assert_eq!(result.one("policy")?, policy);
        let peer = Archive::memory()?;
        let head = peer.merge_head(&study.db, issued.id()?)?;
        assert_eq!(
            peer.compare_registered(&peer.head(head)?, &request, &keys, policy, DefinedStudy)?,
            id
        );
        assert!(peer.resolve(head, id, "audit").is_err());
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
    let raw = study.bytes()?;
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
        study.signed_trial(plan, sealed_head, observations, 0, key)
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
    let mut tuple = log.clone();
    tuple[1] = json!([
        log[1]["id"],
        log[1]["task"],
        log[1]["arm"],
        log[1]["costs"],
        log[1]["value"]
    ]);
    let invalid = [
        (
            trial(open, &tuple, &signer)?,
            InvalidStudyObservation { index: 1 },
        ),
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
            .compare_registered(&current, request, &keys, grants, DefinedStudy)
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
            .contains("shared method and protected sample")
    );
    assert_eq!(
        study
            .db
            .compare_registered(
                &current,
                &owner_signed,
                &[owner.verifying_key().into()].into(),
                grants,
                DefinedStudy
            )
            .unwrap_err()
            .downcast::<TrialRejection>()?,
        TrialControlNotIndependent
    );
    assert_eq!(
        study
            .db
            .compare_registered(&current, &good, &keys, restricted, DefinedStudy)
            .unwrap_err()
            .downcast::<Problem>()?,
        Problem::UnapprovedModule(choose)
    );
    assert!(
        study
            .db
            .compare_registered(&current, &good, &keys, Id::blob(b"no policy"), DefinedStudy)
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
    let recipient = Archive::memory()?;
    let head = recipient.merge_head(&study.db, issued.id()?)?;
    assert_eq!(
        recipient.compare_registered(&recipient.head(head)?, &good, &keys, grants, DefinedStudy)?,
        id
    );
    assert!(recipient.resolve(head, id, "audit").is_err());
    Ok(())
}

impl Study {
    /// A lab-defined scoring rule. The protocol does not interpret the labels.
    fn trial_counts(&mut self, gain: i64) -> Result<(Id, Id)> {
        let dim = self.define(json!({"type":"dimension","powers":[]}), vec![])?;
        let n = self.define(json!({"type":"quantity"}), vec![link("dimension", dim)])?;
        let one = self.unit(n, [1, 1])?;
        let grade = self.define(json!({"type":"vocabulary","terms":["pass","miss"]}), vec![])?;
        let series = self.sequence(grade)?;
        let totals = self.define(
            json!({"type":"datatype","constructors":{"counts":["n","n","n"]}}),
            vec![named("component-type", "n", n)],
        )?;
        let increment = self.program(&[("sum", n), ("item", grade)], json!({"type":"method","steps":[
            {"op":"input","name":"sum"},{"op":"input","name":"item"},{"op":"symbol","term":"pass"},
            {"op":"equal","left":1,"right":2},{"op":"constant","value":1},
            {"op":"add","left":0,"right":4},{"op":"choose","condition":3,"yes":5,"no":0}
        ]}), vec![named("vocabulary","2",grade),named("unit","4",one),link("result-type",n)])?;
        let regression = self.program(
            &[("sum", n), ("x", grade), ("y", grade)],
            json!({"type":"method","steps":[
                {"op":"input","name":"sum"},{"op":"input","name":"x"},{"op":"input","name":"y"},
                {"op":"symbol","term":"miss"},{"op":"equal","left":1,"right":3},
                {"op":"call","args":[0,2]},{"op":"choose","condition":4,"yes":5,"no":0}
            ]}),
            vec![
                named("vocabulary", "3", grade),
                named("function", "5", increment),
                link("result-type", n),
            ],
        )?;
        let collect = self.program(
            &[("a", n), ("b", n), ("loss", n)],
            json!({"type":"evaluator",
            "cases":[{"when":["a","b","loss"],"then":["counts","a","b","loss"]}]}),
            vec![link("result-type", totals)],
        )?;
        let metric = self.program(
            &[("A", series), ("B", series)],
            json!({"type":"method","steps":[
                {"op":"input","name":"A"},{"op":"input","name":"B"},{"op":"constant","value":0},
                {"op":"fold","sequence":0,"initial":2},{"op":"fold","sequence":1,"initial":2},
                {"op":"fold","sequence":0,"aligned":[1],"initial":2},{"op":"call","args":[3,4,5]}
            ]}),
            vec![
                named("unit", "2", one),
                named("function", "3", increment),
                named("function", "4", increment),
                named("function", "5", regression),
                named("function", "6", collect),
                link("result-type", totals),
            ],
        )?;
        let improves = self.program(&[("x", n), ("y", n)], json!({"type":"rule","steps":[
            {"op":"input","name":"x"},{"op":"input","name":"y"},{"op":"subtract","left":0,"right":1},
            {"op":"constant","value":gain.max(1)-1},{"op":"greater","left":2,"right":3}
        ]}), vec![named("unit","3",one)])?;
        let criterion = self.program(
            &[("metric", totals)],
            json!({"type":"evaluator","cases":[
                {"when":[["counts","x","y","_"]],"then":{"call":"better","args":["x","y"]}}
            ]}),
            vec![named("function", "better", improves)],
        )?;
        Ok((metric, criterion))
    }
}

#[test]
fn scheduled_studies_count_regressions_and_reject_obsolete_plans_beyond_1024() -> Result<()> {
    use naome_protocol::comparison::TrialRejection::{self, *};
    let mut study = Study::new()?;
    let (method, criterion) = study.trial_counts(2)?;
    let parent = support::study_arm(&study.db, 6, vec![])?;
    let child = support::study_arm(&study.db, 7, vec![link("method", parent)])?;
    let tasks = (0..1025)
        .map(|i| {
            study.put(
                Kind::Question,
                json!({"i":i}),
                vec![link("sample", study.source)],
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let plan = |n, parents, rule| -> Result<_> {
        let held = study.put(
            Kind::Manifest,
            json!({}),
            tasks[..n].iter().map(|&id| link("task", id)).collect(),
        )?;
        let mut fields = json!({"rule":rule,"design":{},"schedule":["B","A"],
            "limits":{"A":{"runs":n},"B":{"runs":n}},"comparison_budget":100000,
            "independent_roles":["sample"],"use_range":"trial only","reassess_when":"method revision"});
        if parents {
            fields["parents"] = json!({"A":"B"});
        }
        study.put(
            Kind::Plan,
            fields,
            vec![
                named("arm", "A", child),
                named("arm", "B", parent),
                link("protected", held),
                link("comparison", method),
                link("criterion", criterion),
            ],
        )
    };
    let plans = [
        plan(1024, false, "defined-study")?,
        plan(1025, false, "defined-study")?,
    ];
    let wrong = [
        plan(4, true, "defined-study")?,
        plan(4, false, "paired-count")?,
        plan(4, false, "defined-comparison")?,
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
        study.signed_trial(plan, sealed_head, &rows, 0, &key)
    };
    let trials = [trial(plans[0], 1024)?, trial(plans[1], 1025)?];
    let invalid = wrong.map(|plan| trial(plan, 4).unwrap());
    let current = study.db.snapshot("completed", [sealed_head].into())?;
    let peer = Archive::memory()?;
    peer.merge_head(&study.db, current.id()?)?;
    for db in [&study.db, &peer] {
        let view = db.head(current.id()?)?;
        let run = |request| db.compare_registered(&view, request, &keys, policy, DefinedStudy);
        for (request, reason) in invalid.iter().zip([
            TrialProtocolMismatch,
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
            assert!(result.roles("parent").next().is_none());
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
