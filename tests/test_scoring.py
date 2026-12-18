from datetime import date, timedelta

import pytest

from n8naudit.analyzer import scoring

CATALOG = {"A": {"severity": "critical", "category": "X"}, "B": {"severity": "low", "category": "X"},
           "W": {"severity": "high", "category": "X", "warning_only": True}}


def result(rule, status, scope="w1"):
    return {"rule_id": rule, "status": status, "scope_id": scope}


def finding(rule, severity, scope="w1", **kw):
    return {"finding_id": f"{scope}|{rule}", "rule_id": rule, "severity": severity, "scope_id": scope,
            "scope_type": "workflow", "category": "X", "title": rule, "scope_name": scope, **kw}


def test_weighted_share_of_assessed_controls(policy):
    s = scoring.score_scope([result("A", "pass"), result("B", "fail")], [finding("B", "low")], policy, CATALOG)
    assert s["score"] == round(100 * 10 / 11, 1)
    assert (s["pass"], s["fail"], s["not_assessed"]) == (1, 1, 0)
    assert s["band"] == "good" and s["cap_reason"] is None


def test_failing_control_weighs_at_its_effective_severity(policy):
    # a low control escalated to critical by reachability costs a critical weight
    s = scoring.score_scope([result("A", "pass"), result("B", "fail")], [finding("B", "critical")], policy, CATALOG)
    assert s["score"] == 50.0


def test_not_assessed_and_not_applicable_are_out_of_the_denominator(policy):
    s = scoring.score_scope([result("A", "pass"), result("B", "not_assessed"), result("B", "not_applicable", "w2"),
                             result("W", "fail")], [], policy, CATALOG)
    assert s["score"] == 100.0 and s["not_assessed"] == 1 and s["pass"] == 1


def test_nothing_assessed_is_not_scored(policy):
    s = scoring.score_scope([result("A", "not_assessed")], [], policy, CATALOG)
    assert (s["score"], s["band"], s["band_label"]) == (None, None, "Not scored")


def test_a_finding_only_fails_its_own_scope(policy):
    # regression: matching on rule alone failed the same control in every workflow
    res = [result("B", "fail", "w1"), result("B", "fail", "w2")]
    w1 = scoring.score_scope(res[:1], [finding("B", "low", "w2")], policy, CATALOG)
    w2 = scoring.score_scope(res[1:], [finding("B", "low", "w2")], policy, CATALOG)
    assert (w1["pass"], w1["fail"], w2["pass"], w2["fail"]) == (1, 0, 0, 1)


def test_a_control_point_counts_once_and_fails_if_it_fails_anywhere(policy):
    # 100 workflows pass B and one fails it: B is one failing control point, not 100 passes against 1 failure
    res = [result("A", "pass")] + [result("B", "pass", f"w{i}") for i in range(100)] + [result("B", "fail", "x")]
    s = scoring.score_scope(res, [finding("B", "low", "x")], policy, CATALOG)
    assert (s["pass"], s["fail"]) == (1, 1) and s["score"] == round(100 * 10 / 11, 1)
    # at the worst severity found on any scope
    fs = [finding("B", "low", "x"), finding("B", "critical", "y")]
    s = scoring.score_scope(res + [result("B", "fail", "y")], fs, policy, CATALOG)
    assert s["score"] == 50.0


def test_assessed_somewhere_beats_not_assessed_elsewhere(policy):
    s = scoring.score_scope([result("A", "not_assessed", "w1"), result("A", "pass", "w2"), result("B", "not_assessed")],
                            [], policy, CATALOG)
    assert (s["pass"], s["fail"], s["not_assessed"], s["score"]) == (1, 0, 1, 100.0)


def test_open_critical_holds_the_band_but_not_the_number(policy):
    cat = {**CATALOG, **{f"P{i}": {"severity": "critical", "category": "X"} for i in range(30)}}
    res = [result(f"P{i}", "pass") for i in range(30)] + [result("B", "fail", "x")]
    s = scoring.score_scope(res, [finding("B", "critical", "x")], policy, cat)
    assert s["score"] > 85
    assert s["band"] == "needs_attention" and s["cap_reason"] == "1 open critical finding"


def test_overall_score_counts_every_control_point_once_and_caps(policy, catalog):
    plat = [{"rule_id": "PLT-NET-005", "status": "pass", "scope_id": "platform"}]
    wf = [{"rule_id": "WF-EXP-004", "status": "fail", "scope_id": "w1"},
          {"rule_id": "WF-EXP-001", "status": "pass", "scope_id": "w1"}]
    f = finding("WF-EXP-004", "critical", "w1")
    graphs = [{"id": "w1", "name": "W", "node_count": 1, "untrusted_trigger_types": [], "reaches_dangerous_node": False}]
    out = scoring.score(plat, wf, [f], graphs, catalog, policy)
    g, p, w = out["scores"]["global"], out["scores"]["platform"], out["scores"]["workflows"]
    # three control points: PLT-NET-005 and WF-EXP-001 pass, WF-EXP-004 fails at critical
    W = policy["severity"]["weights"]
    ok = W[catalog_sev(catalog, "PLT-NET-005")] + W[catalog_sev(catalog, "WF-EXP-001")]
    assert g["score"] == round(100 * ok / (ok + W["critical"]), 1)
    assert (g["pass"], g["fail"]) == (p["pass"] + w["pass"], p["fail"] + w["fail"]) == (2, 1)
    assert g["score"] == 50.0 and g["cap_reason"] is None  # already below the band a critical finding caps to
    assert out["stats"]["open_by_severity"]["critical"] == 1
    assert out["per_workflow"][0]["findings"]["by_severity"] == {"critical": 1}
    assert out["stats"]["top_findings"][0]["rule_id"] == "WF-EXP-004"


def catalog_sev(catalog, rule):
    return next(c["severity"] for c in catalog["controls"] if c["rule_id"] == rule)


def test_global_falls_back_to_the_only_scored_scope(policy, catalog):
    plat = [{"rule_id": "PLT-NET-005", "status": "pass", "scope_id": "platform"}]
    out = scoring.score(plat, [], [], [], catalog, policy)
    assert out["scores"]["global"]["score"] == 100.0 and out["scores"]["workflows"]["score"] is None


def test_accepted_warning_and_informational_findings_do_not_score(policy, catalog):
    fs = [finding("WF-CFG-005", "high", status="accepted"), finding("WF-NODE-001", "low", warning_only=True),
          finding("WF-CODE-001", "critical", informational=True)]
    stats = scoring.score([], [], fs, [], catalog, policy)["stats"]
    assert stats["open_total"] == 0
    assert (stats["accepted"], stats["warning_only"], stats["informational"]) == (1, 1, 1)


# --------------------------------------------------------------------------- exceptions
FUTURE = (date.today() + timedelta(days=30)).isoformat()
PAST = (date.today() - timedelta(days=1)).isoformat()


@pytest.mark.parametrize("match,accepted", [
    ({"rule_id": "B"}, True),
    ({"rule_id": "B", "scope_id": "w1"}, True),
    ({"rule_id": "B", "scope_id": "w2"}, False),
    ({"finding_id": "w1|B"}, True),
    ({"rule_id": "A"}, False),
])
def test_exception_matching(match, accepted):
    f = finding("B", "low")
    issues = scoring.apply_exceptions([f], [{"match": match, "reason": "ok", "expires_at": FUTURE}])
    assert issues == [] and (f["status"] == "accepted") is accepted
    if accepted:
        assert f["exception"]["reason"] == "ok"


@pytest.mark.parametrize("ex,issue", [
    ({"expires_at": PAST, "reason": "ok"}, "expired"),
    ({"expires_at": FUTURE}, "lacks a reason"),
    ({"reason": "ok"}, "lacks a reason"),
])
def test_an_invalid_exception_grants_nothing(ex, issue):
    f = finding("B", "low")
    issues = scoring.apply_exceptions([f], [{"match": {"rule_id": "B"}, **ex}])
    assert f["status"] == "open"
    assert len(issues) == 1 and issue in issues[0]["issue"]


def test_exception_expiry_accepts_timestamps(policy):
    f = finding("B", "low")
    scoring.apply_exceptions([f], [{"match": {"rule_id": "B"}, "reason": "ok", "expires_at": FUTURE + "T00:00:00Z"}])
    assert f["status"] == "accepted"
