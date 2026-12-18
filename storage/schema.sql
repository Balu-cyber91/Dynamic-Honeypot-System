-- SQLite Schema for AI-Driven Dynamic Honeypot System
-- Stores attacker telemetry, sessions, commands, ML classifications/predictions,
-- Q-Learning decisions, adaptive deception responses, and system audit events.
-- Deliberately omits plaintext password columns.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS attackers (
    attacker_id INTEGER PRIMARY KEY AUTOINCREMENT,
    src_ip TEXT NOT NULL UNIQUE,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    total_sessions INTEGER NOT NULL DEFAULT 0,
    total_commands INTEGER NOT NULL DEFAULT 0,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    highest_risk_level TEXT NOT NULL DEFAULT 'Low'
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    src_ip TEXT NOT NULL,
    dst_port INTEGER NOT NULL DEFAULT 2222,
    start_time TEXT NOT NULL,
    end_time TEXT NOT NULL,
    duration_seconds REAL NOT NULL DEFAULT 0.0,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    success_logins INTEGER NOT NULL DEFAULT 0,
    usernames_tried TEXT NOT NULL DEFAULT '[]',
    total_commands INTEGER NOT NULL DEFAULT 0,
    total_events INTEGER NOT NULL DEFAULT 0,
    is_closed INTEGER NOT NULL DEFAULT 0,
    predicted_category TEXT DEFAULT 'Benign or Unknown Activity',
    risk_level TEXT DEFAULT 'Low',
    prediction_confidence REAL DEFAULT 0.0,
    q_state TEXT DEFAULT 'S0_RECONNAISSANCE',
    total_reward REAL NOT NULL DEFAULT 0.0,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (src_ip) REFERENCES attackers(src_ip) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS commands (
    command_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    command_text TEXT NOT NULL,
    qcowrie_state TEXT NOT NULL,
    qcowrie_action TEXT NOT NULL,
    technique_id TEXT NOT NULL,
    is_malicious_indicator INTEGER NOT NULL DEFAULT 0,
    command_hash TEXT NOT NULL UNIQUE,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS attack_predictions (
    prediction_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    predicted_category TEXT NOT NULL,
    raw_top_category TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    confidence REAL NOT NULL,
    is_low_confidence INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ml_classifications (
    classification_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    predicted_category TEXT NOT NULL,
    confidence REAL NOT NULL,
    risk_level TEXT NOT NULL,
    probabilities_json TEXT NOT NULL,
    features_json TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS q_learning_decisions (
    decision_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    previous_state TEXT NOT NULL,
    next_state TEXT NOT NULL,
    observed_action TEXT NOT NULL,
    selected_action TEXT NOT NULL,
    q_value_before REAL NOT NULL,
    q_value_after REAL NOT NULL,
    reward REAL NOT NULL,
    technique_id TEXT NOT NULL,
    mapping_reason TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS adaptive_responses (
    response_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    command_text TEXT NOT NULL,
    response_mode TEXT NOT NULL,
    deception_strategy TEXT NOT NULL,
    mutations_json TEXT NOT NULL,
    applies_to_active_session INTEGER NOT NULL DEFAULT 1,
    requires_new_cowrie_session INTEGER NOT NULL DEFAULT 0,
    delay_seconds REAL NOT NULL DEFAULT 0.0,
    description TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS system_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    component TEXT NOT NULL,
    severity TEXT NOT NULL,
    message TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_sessions_updated ON sessions(updated_at);
CREATE INDEX IF NOT EXISTS idx_sessions_ip ON sessions(src_ip);
CREATE INDEX IF NOT EXISTS idx_commands_session ON commands(session_id);
CREATE INDEX IF NOT EXISTS idx_predictions_session ON attack_predictions(session_id);
CREATE INDEX IF NOT EXISTS idx_qdecisions_session ON q_learning_decisions(session_id);
CREATE INDEX IF NOT EXISTS idx_responses_session ON adaptive_responses(session_id);
CREATE INDEX IF NOT EXISTS idx_sysevents_time ON system_events(timestamp);
