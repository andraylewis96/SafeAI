;; SafeAI Tracker Contract
;; A comprehensive system for tracking and alerting on adversarial AI model behavior
;; Provides security monitoring, incident reporting, and risk assessment capabilities

;; ===== CONSTANTS =====

;; Error codes
(define-constant ERR-NOT-AUTHORIZED u100)
(define-constant ERR-INVALID-MODEL-ID u101)
(define-constant ERR-INVALID-ALERT-LEVEL u102)
(define-constant ERR-MODEL-NOT-FOUND u103)
(define-constant ERR-INCIDENT-NOT-FOUND u104)
(define-constant ERR-INVALID-RISK-SCORE u105)
(define-constant ERR-DUPLICATE-MODEL u106)
(define-constant ERR-INVALID-TIMESTAMP u107)
(define-constant ERR-ALERT-ALREADY-RESOLVED u108)
(define-constant ERR-INSUFFICIENT-PERMISSIONS u109)
(define-constant ERR-INVALID-SEVERITY u110)

;; Alert levels
(define-constant ALERT-LEVEL-LOW u1)
(define-constant ALERT-LEVEL-MEDIUM u2)
(define-constant ALERT-LEVEL-HIGH u3)
(define-constant ALERT-LEVEL-CRITICAL u4)

;; Model status
(define-constant MODEL-STATUS-ACTIVE u1)
(define-constant MODEL-STATUS-SUSPICIOUS u2)
(define-constant MODEL-STATUS-QUARANTINED u3)
(define-constant MODEL-STATUS-TERMINATED u4)

;; Incident types
(define-constant INCIDENT-TYPE-ADVERSARIAL-ATTACK u1)
(define-constant INCIDENT-TYPE-DATA-POISONING u2)
(define-constant INCIDENT-TYPE-MODEL-EXTRACTION u3)
(define-constant INCIDENT-TYPE-PRIVACY-BREACH u4)
(define-constant INCIDENT-TYPE-BACKDOOR-DETECTED u5)
(define-constant INCIDENT-TYPE-BIAS-ANOMALY u6)

;; Maximum values
(define-constant MAX-RISK-SCORE u100)
(define-constant MAX-MODEL-NAME-LENGTH u64)
(define-constant MAX-DESCRIPTION-LENGTH u256)

;; ===== DATA VARIABLES =====

;; Contract owner and administrators
(define-data-var contract-owner principal tx-sender)
(define-data-var admin-count uint u0)
(define-data-var total-models uint u0)
(define-data-var total-incidents uint u0)
(define-data-var total-alerts uint u0)
(define-data-var emergency-mode bool false)

;; ===== DATA MAPS =====

;; Administrator permissions
(define-map administrators principal bool)

;; AI Model registry
(define-map ai-models 
    uint 
    {
        model-id: uint,
        name: (string-ascii 64),
        owner: principal,
        created-at: uint,
        last-updated: uint,
        risk-score: uint,
        status: uint,
        total-incidents: uint,
        description: (string-ascii 256)
    }
)

;; Security incidents tracking
(define-map security-incidents
    uint
    {
        incident-id: uint,
        model-id: uint,
        incident-type: uint,
        severity: uint,
        reporter: principal,
        timestamp: uint,
        resolved: bool,
        resolution-timestamp: (optional uint),
        description: (string-ascii 256),
        evidence-hash: (optional (buff 32))
    }
)

;; Alert system
(define-map security-alerts
    uint
    {
        alert-id: uint,
        model-id: uint,
        incident-id: uint,
        alert-level: uint,
        created-at: uint,
        acknowledged: bool,
        acknowledged-by: (optional principal),
        alert-message: (string-ascii 256)
    }
)

;; Model risk assessments
(define-map risk-assessments
    uint
    {
        model-id: uint,
        assessment-date: uint,
        assessor: principal,
        risk-factors: uint,
        mitigation-score: uint,
        next-review-date: uint,
        notes: (string-ascii 256)
    }
)

;; Model owners for quick lookup
(define-map model-owners uint principal)

;; User permissions for specific models
(define-map model-permissions
    { model-id: uint, user: principal }
    { can-view: bool, can-report: bool, can-manage: bool }
)

;; ===== PRIVATE FUNCTIONS =====

;; Check if caller is contract owner
(define-private (is-contract-owner)
    (is-eq tx-sender (var-get contract-owner))
)

;; Check if caller is administrator
(define-private (is-administrator)
    (or (is-contract-owner)
        (default-to false (map-get? administrators tx-sender))
    )
)

;; Check if caller can manage specific model
(define-private (can-manage-model (model-id uint))
    (or (is-administrator)
        (is-eq tx-sender (default-to tx-sender (map-get? model-owners model-id)))
        (get can-manage (default-to { can-view: false, can-report: false, can-manage: false }
                                   (map-get? model-permissions { model-id: model-id, user: tx-sender })))
    )
)

;; Validate risk score
(define-private (is-valid-risk-score (score uint))
    (<= score MAX-RISK-SCORE)
)

;; Validate alert level
(define-private (is-valid-alert-level (level uint))
    (and (>= level ALERT-LEVEL-LOW) (<= level ALERT-LEVEL-CRITICAL))
)

;; Validate model status
(define-private (is-valid-status (status uint))
    (and (>= status MODEL-STATUS-ACTIVE) (<= status MODEL-STATUS-TERMINATED))
)

;; Calculate dynamic risk score based on incident history
(define-private (calculate-risk-score (model-id uint) (base-score uint))
    (let (
        (model-data (unwrap-panic (map-get? ai-models model-id)))
        (incident-count (get total-incidents model-data))
        (risk-multiplier (if (> incident-count u5) u20 (* incident-count u3)))
        (calculated-score (+ base-score risk-multiplier))
    )
        (if (> calculated-score MAX-RISK-SCORE) MAX-RISK-SCORE calculated-score)
    )
)

;; Generate next model ID
(define-private (get-next-model-id)
    (+ (var-get total-models) u1)
)

;; Generate next incident ID
(define-private (get-next-incident-id)
    (+ (var-get total-incidents) u1)
)

;; Generate next alert ID
(define-private (get-next-alert-id)
    (+ (var-get total-alerts) u1)
)

;; ===== PUBLIC FUNCTIONS =====

;; Initialize contract (called once)
(define-public (initialize)
    (begin
        (asserts! (is-contract-owner) (err ERR-NOT-AUTHORIZED))
        (map-set administrators tx-sender true)
        (var-set admin-count u1)
        (ok true)
    )
)

;; Add administrator
(define-public (add-administrator (admin principal))
    (begin
        (asserts! (is-contract-owner) (err ERR-NOT-AUTHORIZED))
        (map-set administrators admin true)
        (var-set admin-count (+ (var-get admin-count) u1))
        (ok true)
    )
)

;; Register new AI model
(define-public (register-ai-model 
    (name (string-ascii 64))
    (description (string-ascii 256))
    (initial-risk-score uint)
)
    (let (
        (model-id (get-next-model-id))
        (current-time stacks-block-height)
    )
        (asserts! (is-administrator) (err ERR-NOT-AUTHORIZED))
        (asserts! (is-valid-risk-score initial-risk-score) (err ERR-INVALID-RISK-SCORE))
        (asserts! (<= (len name) MAX-MODEL-NAME-LENGTH) (err ERR-INVALID-MODEL-ID))
        (asserts! (<= (len description) MAX-DESCRIPTION-LENGTH) (err ERR-INVALID-MODEL-ID))
        
        (map-set ai-models model-id {
            model-id: model-id,
            name: name,
            owner: tx-sender,
            created-at: current-time,
            last-updated: current-time,
            risk-score: initial-risk-score,
            status: MODEL-STATUS-ACTIVE,
            total-incidents: u0,
            description: description
        })
        
        (map-set model-owners model-id tx-sender)
        (var-set total-models model-id)
        
        (ok model-id)
    )
)

;; Report security incident
(define-public (report-security-incident
    (model-id uint)
    (incident-type uint)
    (severity uint)
    (description (string-ascii 256))
    (evidence-hash (optional (buff 32)))
)
    (let (
        (incident-id (get-next-incident-id))
        (current-time stacks-block-height)
        (model-data (unwrap! (map-get? ai-models model-id) (err ERR-MODEL-NOT-FOUND)))
    )
        (asserts! (or (is-administrator) 
                     (get can-report (default-to { can-view: false, can-report: false, can-manage: false }
                                                 (map-get? model-permissions { model-id: model-id, user: tx-sender }))))
                  (err ERR-INSUFFICIENT-PERMISSIONS))
        (asserts! (is-valid-alert-level severity) (err ERR-INVALID-SEVERITY))
        (asserts! (<= (len description) MAX-DESCRIPTION-LENGTH) (err ERR-INVALID-MODEL-ID))
        
        ;; Create incident record
        (map-set security-incidents incident-id {
            incident-id: incident-id,
            model-id: model-id,
            incident-type: incident-type,
            severity: severity,
            reporter: tx-sender,
            timestamp: current-time,
            resolved: false,
            resolution-timestamp: none,
            description: description,
            evidence-hash: evidence-hash
        })
        
        ;; Update model incident count
        (map-set ai-models model-id 
            (merge model-data { 
                total-incidents: (+ (get total-incidents model-data) u1),
                last-updated: current-time
            })
        )
        
        (var-set total-incidents incident-id)
        
        ;; Auto-create alert for high/critical incidents
        (if (>= severity ALERT-LEVEL-HIGH)
            (begin 
                (unwrap-panic (create-security-alert model-id incident-id severity 
                              "High severity incident detected - immediate attention required"))
                u1
            )
            u0
        )
        
        (ok incident-id)
    )
)

;; Create security alert
(define-public (create-security-alert
    (model-id uint)
    (incident-id uint) 
    (alert-level uint)
    (message (string-ascii 256))
)
    (let (
        (alert-id (get-next-alert-id))
        (current-time stacks-block-height)
    )
        (asserts! (is-administrator) (err ERR-NOT-AUTHORIZED))
        (asserts! (is-some (map-get? ai-models model-id)) (err ERR-MODEL-NOT-FOUND))
        (asserts! (is-some (map-get? security-incidents incident-id)) (err ERR-INCIDENT-NOT-FOUND))
        (asserts! (is-valid-alert-level alert-level) (err ERR-INVALID-ALERT-LEVEL))
        
        (map-set security-alerts alert-id {
            alert-id: alert-id,
            model-id: model-id,
            incident-id: incident-id,
            alert-level: alert-level,
            created-at: current-time,
            acknowledged: false,
            acknowledged-by: none,
            alert-message: message
        })
        
        (var-set total-alerts alert-id)
        
        ;; Auto-quarantine model for critical alerts
        (if (is-eq alert-level ALERT-LEVEL-CRITICAL)
            (begin
                (unwrap-panic (update-model-status model-id MODEL-STATUS-QUARANTINED))
                u1
            )
            u0
        )
        
        (ok alert-id)
    )
)

;; Update model status
(define-public (update-model-status (model-id uint) (new-status uint))
    (let (
        (model-data (unwrap! (map-get? ai-models model-id) (err ERR-MODEL-NOT-FOUND)))
        (current-time stacks-block-height)
    )
        (asserts! (can-manage-model model-id) (err ERR-NOT-AUTHORIZED))
        (asserts! (is-valid-status new-status) (err ERR-INVALID-ALERT-LEVEL))
        
        (map-set ai-models model-id
            (merge model-data {
                status: new-status,
                last-updated: current-time
            })
        )
        
        (ok true)
    )
)

;; Acknowledge security alert
(define-public (acknowledge-alert (alert-id uint))
    (let (
        (alert-data (unwrap! (map-get? security-alerts alert-id) (err ERR-INCIDENT-NOT-FOUND)))
        (current-time stacks-block-height)
    )
        (asserts! (is-administrator) (err ERR-NOT-AUTHORIZED))
        (asserts! (not (get acknowledged alert-data)) (err ERR-ALERT-ALREADY-RESOLVED))
        
        (map-set security-alerts alert-id
            (merge alert-data {
                acknowledged: true,
                acknowledged-by: (some tx-sender)
            })
        )
        
        (ok true)
    )
)

;; Resolve security incident
(define-public (resolve-incident (incident-id uint))
    (let (
        (incident-data (unwrap! (map-get? security-incidents incident-id) (err ERR-INCIDENT-NOT-FOUND)))
        (current-time stacks-block-height)
    )
        (asserts! (is-administrator) (err ERR-NOT-AUTHORIZED))
        (asserts! (not (get resolved incident-data)) (err ERR-ALERT-ALREADY-RESOLVED))
        
        (map-set security-incidents incident-id
            (merge incident-data {
                resolved: true,
                resolution-timestamp: (some current-time)
            })
        )
        
        (ok true)
    )
)

;; Update model risk score
(define-public (update-risk-score (model-id uint) (new-score uint))
    (let (
        (model-data (unwrap! (map-get? ai-models model-id) (err ERR-MODEL-NOT-FOUND)))
        (calculated-score (calculate-risk-score model-id new-score))
        (current-time stacks-block-height)
    )
        (asserts! (can-manage-model model-id) (err ERR-NOT-AUTHORIZED))
        (asserts! (is-valid-risk-score new-score) (err ERR-INVALID-RISK-SCORE))
        
        (map-set ai-models model-id
            (merge model-data {
                risk-score: calculated-score,
                last-updated: current-time
            })
        )
        
        (ok calculated-score)
    )
)

;; Set model permissions
(define-public (set-model-permissions 
    (model-id uint) 
    (user principal)
    (can-view bool)
    (can-report bool)
    (can-manage bool)
)
    (begin
        (asserts! (can-manage-model model-id) (err ERR-NOT-AUTHORIZED))
        (asserts! (is-some (map-get? ai-models model-id)) (err ERR-MODEL-NOT-FOUND))
        
        (map-set model-permissions 
            { model-id: model-id, user: user }
            { can-view: can-view, can-report: can-report, can-manage: can-manage }
        )
        
        (ok true)
    )
)

;; ===== READ-ONLY FUNCTIONS =====

;; Get model information
(define-read-only (get-model-info (model-id uint))
    (map-get? ai-models model-id)
)

;; Get incident details
(define-read-only (get-incident-info (incident-id uint))
    (map-get? security-incidents incident-id)
)

;; Get alert details
(define-read-only (get-alert-info (alert-id uint))
    (map-get? security-alerts alert-id)
)

;; Get contract statistics
(define-read-only (get-contract-stats)
    {
        total-models: (var-get total-models),
        total-incidents: (var-get total-incidents),
        total-alerts: (var-get total-alerts),
        admin-count: (var-get admin-count),
        emergency-mode: (var-get emergency-mode)
    }
)

;; Check if user is administrator
(define-read-only (is-admin (user principal))
    (or (is-eq user (var-get contract-owner))
        (default-to false (map-get? administrators user))
    )
)

;; Get model permissions for user
(define-read-only (get-user-model-permissions (model-id uint) (user principal))
    (map-get? model-permissions { model-id: model-id, user: user })
)

