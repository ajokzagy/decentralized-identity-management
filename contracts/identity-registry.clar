;; Identity Registry Smart Contract
;; Self-sovereign identity solution for decentralized identity management

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-unauthorized (err u103))
(define-constant err-invalid-input (err u104))
(define-constant err-identity-revoked (err u105))
(define-constant err-credential-expired (err u106))

;; Data Variables
(define-data-var identity-nonce uint u0)
(define-data-var credential-nonce uint u0)
(define-data-var total-identities uint u0)

;; Data Maps
(define-map identities
    { identity-id: uint }
    {
        owner: principal,
        did: (string-ascii 100),
        public-key: (string-ascii 128),
        created-at: uint,
        updated-at: uint,
        status: (string-ascii 20),
        reputation-score: uint,
        verification-level: uint,
        recovery-address: (optional principal),
        metadata-hash: (string-ascii 64),
        revoked: bool
    }
)

(define-map credentials
    { credential-id: uint }
    {
        issuer: principal,
        subject: uint,
        credential-type: (string-ascii 50),
        issued-at: uint,
        expires-at: (optional uint),
        status: (string-ascii 20),
        schema-hash: (string-ascii 64),
        proof-hash: (string-ascii 64),
        revoked: bool,
        verified: bool
    }
)

(define-map authorized-issuers
    { issuer: principal }
    { authorized: bool, registered-at: uint, trust-score: uint }
)

(define-map identity-credentials
    { identity-id: uint, credential-index: uint }
    { credential-id: uint }
)

(define-map identity-credential-count
    { identity-id: uint }
    { count: uint }
)

(define-map verification-requests
    { request-id: uint }
    {
        requester: principal,
        identity-id: uint,
        requested-at: uint,
        purpose: (string-ascii 100),
        status: (string-ascii 20),
        response-hash: (optional (string-ascii 64))
    }
)

(define-data-var verification-nonce uint u0)

(define-map attestations
    { attestation-id: uint }
    {
        attester: principal,
        identity-id: uint,
        attestation-type: (string-ascii 50),
        claim-hash: (string-ascii 64),
        created-at: uint,
        expires-at: (optional uint),
        verified: bool
    }
)

(define-data-var attestation-nonce uint u0)

;; Authorization Functions
(define-public (authorize-issuer (issuer principal) (trust-score uint))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (asserts! (<= trust-score u100) err-invalid-input)
        (map-set authorized-issuers
            { issuer: issuer }
            { authorized: true, registered-at: stacks-block-height, trust-score: trust-score }
        )
        (ok true)
    )
)

(define-public (revoke-issuer (issuer principal))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (map-set authorized-issuers
            { issuer: issuer }
            { authorized: false, registered-at: stacks-block-height, trust-score: u0 }
        )
        (ok true)
    )
)

;; Identity Registration
(define-public (register-identity
    (did (string-ascii 100))
    (public-key (string-ascii 128))
    (recovery-address (optional principal))
    (metadata-hash (string-ascii 64))
)
    (let
        (
            (new-identity-id (+ (var-get identity-nonce) u1))
            (owner tx-sender)
        )
        (asserts! (> (len did) u0) err-invalid-input)
        (asserts! (> (len public-key) u0) err-invalid-input)
        
        ;; Register identity
        (map-set identities
            { identity-id: new-identity-id }
            {
                owner: owner,
                did: did,
                public-key: public-key,
                created-at: stacks-block-height,
                updated-at: stacks-block-height,
                status: "active",
                reputation-score: u50,
                verification-level: u0,
                recovery-address: recovery-address,
                metadata-hash: metadata-hash,
                revoked: false
            }
        )
        
        ;; Initialize credential count
        (map-set identity-credential-count
            { identity-id: new-identity-id }
            { count: u0 }
        )
        
        ;; Update counters
        (var-set identity-nonce new-identity-id)
        (var-set total-identities (+ (var-get total-identities) u1))
        
        (ok new-identity-id)
    )
)

;; Credential Issuance
(define-public (issue-credential
    (subject-id uint)
    (credential-type (string-ascii 50))
    (expires-at (optional uint))
    (schema-hash (string-ascii 64))
    (proof-hash (string-ascii 64))
)
    (let
        (
            (new-credential-id (+ (var-get credential-nonce) u1))
            (issuer tx-sender)
            (identity-info (unwrap! (map-get? identities { identity-id: subject-id }) err-not-found))
            (credential-count (default-to u0 (get count (map-get? identity-credential-count { identity-id: subject-id }))))
        )
        (asserts! (is-authorized-issuer issuer) err-unauthorized)
        (asserts! (not (get revoked identity-info)) err-identity-revoked)
        (asserts! (> (len credential-type) u0) err-invalid-input)
        
        ;; Issue credential
        (map-set credentials
            { credential-id: new-credential-id }
            {
                issuer: issuer,
                subject: subject-id,
                credential-type: credential-type,
                issued-at: stacks-block-height,
                expires-at: expires-at,
                status: "active",
                schema-hash: schema-hash,
                proof-hash: proof-hash,
                revoked: false,
                verified: true
            }
        )
        
        ;; Link credential to identity
        (map-set identity-credentials
            { identity-id: subject-id, credential-index: credential-count }
            { credential-id: new-credential-id }
        )
        
        ;; Update credential count
        (map-set identity-credential-count
            { identity-id: subject-id }
            { count: (+ credential-count u1) }
        )
        
        ;; Update reputation score
        (map-set identities
            { identity-id: subject-id }
            (merge identity-info {
                reputation-score: (if (< (+ (get reputation-score identity-info) u5) u100) 
                                    (+ (get reputation-score identity-info) u5) 
                                    u100),
                updated-at: stacks-block-height
            })
        )
        
        ;; Update global counter
        (var-set credential-nonce new-credential-id)
        
        (ok new-credential-id)
    )
)

;; Credential Verification
(define-public (verify-credential (credential-id uint))
    (let
        (
            (credential-info (unwrap! (map-get? credentials { credential-id: credential-id }) err-not-found))
        )
        (asserts! (not (get revoked credential-info)) err-invalid-input)
        (asserts! (match (get expires-at credential-info)
            expires (> expires stacks-block-height)
            true) err-credential-expired)
        
        (ok {
            issuer: (get issuer credential-info),
            subject: (get subject credential-info),
            type: (get credential-type credential-info),
            issued-at: (get issued-at credential-info),
            verified: (get verified credential-info)
        })
    )
)

;; Identity Updates
(define-public (update-identity
    (identity-id uint)
    (new-public-key (string-ascii 128))
    (new-metadata-hash (string-ascii 64))
)
    (let
        (
            (identity-info (unwrap! (map-get? identities { identity-id: identity-id }) err-not-found))
        )
        (asserts! (is-eq tx-sender (get owner identity-info)) err-unauthorized)
        (asserts! (not (get revoked identity-info)) err-identity-revoked)
        
        (map-set identities
            { identity-id: identity-id }
            (merge identity-info {
                public-key: new-public-key,
                metadata-hash: new-metadata-hash,
                updated-at: stacks-block-height
            })
        )
        
        (ok true)
    )
)

;; Identity Recovery
(define-public (recover-identity (identity-id uint) (new-owner principal))
    (let
        (
            (identity-info (unwrap! (map-get? identities { identity-id: identity-id }) err-not-found))
        )
        (asserts! (is-eq tx-sender (unwrap! (get recovery-address identity-info) err-unauthorized)) err-unauthorized)
        (asserts! (not (get revoked identity-info)) err-identity-revoked)
        
        (map-set identities
            { identity-id: identity-id }
            (merge identity-info {
                owner: new-owner,
                updated-at: stacks-block-height
            })
        )
        
        (ok true)
    )
)

;; Revocation Functions
(define-public (revoke-identity (identity-id uint))
    (let
        (
            (identity-info (unwrap! (map-get? identities { identity-id: identity-id }) err-not-found))
        )
        (asserts! (or (is-eq tx-sender (get owner identity-info))
                     (is-eq tx-sender contract-owner)) err-unauthorized)
        
        (map-set identities
            { identity-id: identity-id }
            (merge identity-info {
                status: "revoked",
                revoked: true,
                updated-at: stacks-block-height
            })
        )
        
        (ok true)
    )
)

(define-public (revoke-credential (credential-id uint))
    (let
        (
            (credential-info (unwrap! (map-get? credentials { credential-id: credential-id }) err-not-found))
        )
        (asserts! (or (is-eq tx-sender (get issuer credential-info))
                     (is-eq tx-sender contract-owner)) err-unauthorized)
        
        (map-set credentials
            { credential-id: credential-id }
            (merge credential-info {
                status: "revoked",
                revoked: true
            })
        )
        
        (ok true)
    )
)

;; Attestation Functions
(define-public (create-attestation
    (identity-id uint)
    (attestation-type (string-ascii 50))
    (claim-hash (string-ascii 64))
    (expires-at (optional uint))
)
    (let
        (
            (new-attestation-id (+ (var-get attestation-nonce) u1))
            (identity-info (unwrap! (map-get? identities { identity-id: identity-id }) err-not-found))
        )
        (asserts! (not (get revoked identity-info)) err-identity-revoked)
        
        (map-set attestations
            { attestation-id: new-attestation-id }
            {
                attester: tx-sender,
                identity-id: identity-id,
                attestation-type: attestation-type,
                claim-hash: claim-hash,
                created-at: stacks-block-height,
                expires-at: expires-at,
                verified: true
            }
        )
        
        (var-set attestation-nonce new-attestation-id)
        
        (ok new-attestation-id)
    )
)

;; Verification Request
(define-public (request-verification
    (identity-id uint)
    (purpose (string-ascii 100))
)
    (let
        (
            (new-request-id (+ (var-get verification-nonce) u1))
            (identity-info (unwrap! (map-get? identities { identity-id: identity-id }) err-not-found))
        )
        (asserts! (not (get revoked identity-info)) err-identity-revoked)
        
        (map-set verification-requests
            { request-id: new-request-id }
            {
                requester: tx-sender,
                identity-id: identity-id,
                requested-at: stacks-block-height,
                purpose: purpose,
                status: "pending",
                response-hash: none
            }
        )
        
        (var-set verification-nonce new-request-id)
        
        (ok new-request-id)
    )
)

;; Read-only Functions
(define-read-only (get-identity (identity-id uint))
    (map-get? identities { identity-id: identity-id })
)

(define-read-only (get-credential (credential-id uint))
    (map-get? credentials { credential-id: credential-id })
)

(define-read-only (get-attestation (attestation-id uint))
    (map-get? attestations { attestation-id: attestation-id })
)

(define-read-only (is-authorized-issuer (issuer principal))
    (default-to false (get authorized (map-get? authorized-issuers { issuer: issuer })))
)

(define-read-only (get-identity-credentials (identity-id uint) (credential-index uint))
    (map-get? identity-credentials { identity-id: identity-id, credential-index: credential-index })
)

(define-read-only (get-total-identities)
    (var-get total-identities)
)

(define-read-only (is-identity-active (identity-id uint))
    (match (map-get? identities { identity-id: identity-id })
        identity-info (and (is-eq (get status identity-info) "active")
                          (not (get revoked identity-info)))
        false
    )
)

(define-read-only (get-verification-request (request-id uint))
    (map-get? verification-requests { request-id: request-id })
)

(define-read-only (get-contract-owner)
    contract-owner
)

;; title: identity-registry
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

