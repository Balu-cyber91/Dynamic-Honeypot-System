"""Unit tests for Phase 5: ML-to-Q-Cowrie State Mapping and Q-Learning Decision Engine."""

from __future__ import annotations

from adaptive_engine.decision_engine import AdaptiveDecisionEngine
from adaptive_engine.state_mapper import StateMapper
from ml_engine.predict_attack import AttackPrediction
from ml_engine.preprocess import ATTACK_CATEGORIES
from q_cowrie.constants import AttackAction, AttackState, ResponseMode


def test_state_mapper_covers_all_10_categories() -> None:
    mapper = StateMapper("qcowrie/data/malicious_domains.txt")
    for category in ATTACK_CATEGORIES:
        mapped = mapper.map_prediction(category, confidence=0.85)
        assert isinstance(mapped.state, AttackState)
        assert isinstance(mapped.action, AttackAction)
        assert 0 <= int(mapped.state) <= 7
        assert 0 <= int(mapped.action) <= 5
        assert mapped.technique_id.startswith("T")


def test_state_mapper_handles_arbitrary_and_low_confidence() -> None:
    mapper = StateMapper("qcowrie/data/malicious_domains.txt")
    unknown = mapper.map_prediction("NonExistentAttackLabel", confidence=0.95)
    assert unknown.ml_category == "Benign or Unknown Activity"
    assert unknown.state == AttackState.S0_RECONNAISSANCE

    low_conf = mapper.map_prediction("Resource Hijacking", confidence=0.20, confidence_threshold=0.40)
    assert low_conf.ml_category == "Benign or Unknown Activity"
    assert low_conf.state == AttackState.S0_RECONNAISSANCE


def test_decision_engine_reuses_qcowrie_q_table_and_updates() -> None:
    engine = AdaptiveDecisionEngine(
        q_table_path="qcowrie/models/q_table.json",
        malicious_domains_path="qcowrie/data/malicious_domains.txt",
        online_learning=True,
        online_alpha=0.1,
        persist_q_updates=False,
    )

    recon_pred = AttackPrediction(
        predicted_category="Reconnaissance",
        raw_top_category="Reconnaissance",
        confidence=0.92,
        risk_level="Low",
        is_low_confidence=False,
        probabilities={"Reconnaissance": 0.92},
    )
    d1 = engine.decide("sess_x", recon_pred, command="uname -a")
    assert d1.previous_state == AttackState.S0_RECONNAISSANCE
    assert d1.next_state == AttackState.S0_RECONNAISSANCE
    assert d1.reward == 2.0
    assert d1.q_value_after != d1.q_value_before

    miner_pred = AttackPrediction(
        predicted_category="Resource Hijacking",
        raw_top_category="Resource Hijacking",
        confidence=0.95,
        risk_level="Critical",
        is_low_confidence=False,
        probabilities={"Resource Hijacking": 0.95},
    )
    d2 = engine.decide("sess_x", miner_pred, command="./xmrig -o pool.minexmr.com:443")
    assert d2.previous_state == AttackState.S0_RECONNAISSANCE
    assert d2.next_state == AttackState.S5_RESOURCE_HIJACKING
    assert d2.reward == 5.0
    assert d2.response_mode in (ResponseMode.BLOCK, ResponseMode.DELAY)
    assert engine.get_session_state("sess_x") == AttackState.S5_RESOURCE_HIJACKING

    snap = engine.get_q_table_snapshot()
    assert len(snap["q_table"]) == 8
    assert len(snap["q_table"][0]) == 6
