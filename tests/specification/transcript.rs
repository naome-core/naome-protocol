//! Validate the non-derivable input roles against the evaluator's actual
//! Check and task emission sites. Capture error text before display formatting.
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use syn::{Expr, ExprMethodCall, Lit, Token, punctuated::Punctuated, visit::Visit};

fn literal(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Lit(e) => match &e.lit {
            Lit::Str(s) => Some(s.value()),
            _ => None,
        },
        Expr::Reference(r) => literal(&r.expr),
        _ => None,
    }
}

struct Contract<'a> {
    checks: &'a Value,
    tasks: &'a Value,
    errors: BTreeSet<String>,
    constants: BTreeMap<String, String>,
}

impl Contract<'_> {
    fn emission(&self, call: &ExprMethodCall) {
        let args = &call.args;
        if call.method == "open_named" && args.len() == 3 {
            if let Some(code) = literal(&args[0]) {
                assert_eq!(
                    self.tasks[&code]["message"],
                    literal(&args[2]).unwrap(),
                    "{code}"
                );
            }
            return;
        }
        let unknown = call.method == "unknown" && args.len() == 3;
        let passed = call.method == "pass" && args.len() == 3;
        if !unknown && !passed && !(call.method == "check" && args.len() == 4) {
            return;
        }
        let name = match &args[0] {
            Expr::Path(p) => {
                let key = p.path.segments.last().unwrap().ident.to_string();
                if key == "METHOD" {
                    Some(naome_protocol::science::METHOD.to_owned())
                } else {
                    self.constants.get(&key).cloned()
                }
            }
            other => literal(other),
        };
        let status = if passed {
            Some("pass")
        } else if unknown {
            Some("unknown")
        } else if let Expr::Path(p) = &args[1] {
            match p.path.segments.last().unwrap().ident.to_string().as_str() {
                "Pass" => Some("pass"),
                "Fail" => Some("fail"),
                "NotApplicable" => Some("not_applicable"),
                "Unknown" => Some("unknown"),
                _ => None,
            }
        } else {
            None
        };
        let basis = literal(&args[args.len() - 2]);
        let count = match args.last().unwrap() {
            Expr::Reference(r) => match &*r.expr {
                Expr::Array(a) => Some(a.elems.len()),
                _ => None,
            },
            _ => None,
        };
        assert!(
            self.checks.as_object().unwrap().iter().any(|(test, rows)| {
                name.as_ref().map_or_else(
                    || test.contains('{') || matches!(test.as_str(), "synthesis" | "judgment"),
                    |s| s == test,
                ) && rows.as_array().unwrap().iter().any(|row| {
                    let inputs = row["inputs"].as_array().unwrap();
                    status.is_none_or(|value| row["status"] == value)
                        && basis.as_ref().is_none_or(|value| row["basis"] == *value)
                        && (!unknown || row["task"] == "check")
                        && count.is_none_or(|n| inputs.len() == n)
                })
            }),
            "unpublished check {name:?} {status:?} {basis:?} {count:?}"
        );
    }
}

impl<'ast> Visit<'ast> for Contract<'_> {
    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        // Typed failures can retain the same literal receipt diagnostic.
        for attribute in &item.attrs {
            if attribute.path().is_ident("error")
                && let Ok(message) = attribute.parse_args::<syn::LitStr>()
            {
                self.errors.insert(message.value());
            }
        }
        syn::visit::visit_item_struct(self, item);
    }

    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        if let Some(value) = literal(&item.expr) {
            self.constants.insert(item.ident.to_string(), value);
        }
    }

    fn visit_expr_method_call(&mut self, call: &'ast ExprMethodCall) {
        self.emission(call);
        if call.method == "context"
            && let Some(message) = call.args.first().and_then(literal)
        {
            self.errors.insert(message);
        }
        if call.method == "with_context"
            && let Some(Expr::Closure(closure)) = call.args.first()
            && let Expr::Macro(expr) = closure.body.as_ref()
            && expr.mac.path.is_ident("format")
        {
            let args = expr
                .mac
                .parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated)
                .unwrap();
            if let Some(message) = args.first().and_then(literal) {
                self.errors.insert(message);
            }
        }
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        let name = m.path.segments.last().unwrap().ident.to_string();
        if matches!(name.as_str(), "ensure" | "bail" | "anyhow") {
            let args = m
                .parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated)
                .unwrap();
            if let Some(s) = args.get(usize::from(name == "ensure")).and_then(literal) {
                self.errors.insert(s);
            }
        }
    }
}

pub fn catalogue(receipt: &Value) -> Value {
    let mut contract = Contract {
        checks: &receipt["checks"],
        tasks: &receipt["task_templates"],
        errors: BTreeSet::new(),
        constants: BTreeMap::new(),
    };
    for (name, rows) in contract.checks.as_object().unwrap() {
        for row in rows.as_array().unwrap() {
            if let Some(code) = row["task"].as_str() {
                assert!(
                    contract.tasks.get(code).is_some(),
                    "{name} uses unknown task {code}"
                );
            }
        }
    }
    for file in [
        "science",
        "evaluation",
        "evaluation/argument_evidence",
        "evaluation/delegation",
        "evaluation/usage",
        "evaluation/measurement",
        "evaluation/notice_coverage",
        "evaluation/inventory",
        "evaluation/correction",
        "evaluation/dependency_correction",
        "evaluation/reviewed_warrant",
        "evaluation/science",
        "evaluation/outcomes",
        "science/evidence",
        "science/program",
    ] {
        let src = std::fs::read_to_string(format!("src/{file}.rs")).unwrap();
        contract.visit_file(&syn::parse_file(&src).unwrap());
    }
    json!(contract.errors)
}
