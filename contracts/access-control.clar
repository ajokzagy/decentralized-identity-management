;; Access Control Smart Contract
;; Role-based access control system for decentralized identity management

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u200))
(define-constant err-not-found (err u201))
(define-constant err-unauthorized (err u202))
(define-constant err-invalid-input (err u203))
(define-constant err-role-not-found (err u204))
(define-constant err-permission-denied (err u205))
(define-constant err-resource-locked (err u206))

;; Data Variables
(define-data-var role-nonce uint u0)
(define-data-var resource-nonce uint u0)
(define-data-var policy-nonce uint u0)

;; Data Maps
(define-map roles
    { role-id: uint }
    {
        name: (string-ascii 50),
        description: (string-ascii 200),
        created-by: principal,
        created-at: uint,
        active: bool,
        permissions: (list 10 (string-ascii 50)),
        hierarchy-level: uint
    }
)

(define-map user-roles
    { user: principal, role-id: uint }
    {
        assigned-at: uint,
        assigned-by: principal,
        expires-at: (optional uint),
        active: bool
    }
)

(define-map resources
    { resource-id: uint }
    {
        name: (string-ascii 100),
        resource-type: (string-ascii 50),
        owner: principal,
        created-at: uint,
        access-level: (string-ascii 20),
        metadata-hash: (string-ascii 64),
        locked: bool
    }
)

(define-map permission-definitions
    { permission-name: (string-ascii 50) }
    {
        description: (string-ascii 200),
        resource-types: (list 5 (string-ascii 50)),
        created-at: uint,
        active: bool
    }
)

(define-map access-policies
    { policy-id: uint }
    {
        name: (string-ascii 100),
        resource-id: uint,
        role-id: uint,
        permissions: (list 10 (string-ascii 50)),
        conditions: (string-ascii 300),
        created-by: principal,
        created-at: uint,
        active: bool
    }
)

(define-map access-logs
    { log-id: uint }
    {
        user: principal,
        resource-id: uint,
        action: (string-ascii 50),
        timestamp: uint,
        granted: bool,
        reason: (string-ascii 100)
    }
)

(define-data-var log-nonce uint u0)

(define-map delegation-rules
    { delegator: principal, delegatee: principal }
    {
        permissions: (list 10 (string-ascii 50)),
        resources: (list 5 uint),
        created-at: uint,
        expires-at: uint,
        active: bool
    }
)

;; Role Management Functions
(define-public (create-role
    (name (string-ascii 50))
    (description (string-ascii 200))
    (permissions (list 10 (string-ascii 50)))
    (hierarchy-level uint)
)
    (let
        (
            (new-role-id (+ (var-get role-nonce) u1))
        )
        (asserts! (> (len name) u0) err-invalid-input)
        (asserts! (<= hierarchy-level u10) err-invalid-input)
        
        (map-set roles
            { role-id: new-role-id }
            {
                name: name,
                description: description,
                created-by: tx-sender,
                created-at: stacks-block-height,
                active: true,
                permissions: permissions,
                hierarchy-level: hierarchy-level
            }
        )
        
        (var-set role-nonce new-role-id)
        (ok new-role-id)
    )
)

(define-public (assign-role
    (user principal)
    (role-id uint)
    (expires-at (optional uint))
)
    (let
        (
            (role-info (unwrap! (map-get? roles { role-id: role-id }) err-role-not-found))
        )
        (asserts! (get active role-info) err-invalid-input)
        
        (map-set user-roles
            { user: user, role-id: role-id }
            {
                assigned-at: stacks-block-height,
                assigned-by: tx-sender,
                expires-at: expires-at,
                active: true
            }
        )
        
        (ok true)
    )
)

(define-public (revoke-role (user principal) (role-id uint))
    (let
        (
            (role-assignment (unwrap! (map-get? user-roles { user: user, role-id: role-id }) err-not-found))
        )
        (asserts! (or (is-eq tx-sender (get assigned-by role-assignment))
                     (is-eq tx-sender contract-owner)) err-unauthorized)
        
        (map-set user-roles
            { user: user, role-id: role-id }
            (merge role-assignment { active: false })
        )
        
        (ok true)
    )
)

;; Resource Management
(define-public (create-resource
    (name (string-ascii 100))
    (resource-type (string-ascii 50))
    (access-level (string-ascii 20))
    (metadata-hash (string-ascii 64))
)
    (let
        (
            (new-resource-id (+ (var-get resource-nonce) u1))
        )
        (asserts! (> (len name) u0) err-invalid-input)
        
        (map-set resources
            { resource-id: new-resource-id }
            {
                name: name,
                resource-type: resource-type,
                owner: tx-sender,
                created-at: stacks-block-height,
                access-level: access-level,
                metadata-hash: metadata-hash,
                locked: false
            }
        )
        
        (var-set resource-nonce new-resource-id)
        (ok new-resource-id)
    )
)

;; Permission Checking
(define-public (check-permission
    (user principal)
    (resource-id uint)
    (action (string-ascii 50))
)
    (let
        (
            (resource-info (unwrap! (map-get? resources { resource-id: resource-id }) err-not-found))
            (has-permission (has-user-permission user resource-id action))
            (new-log-id (+ (var-get log-nonce) u1))
        )
        (asserts! (not (get locked resource-info)) err-resource-locked)
        
        ;; Log access attempt
        (map-set access-logs
            { log-id: new-log-id }
            {
                user: user,
                resource-id: resource-id,
                action: action,
                timestamp: stacks-block-height,
                granted: has-permission,
                reason: (if has-permission "Permission granted" "Permission denied")
            }
        )
        
        (var-set log-nonce new-log-id)
        
        (if has-permission
            (ok true)
            (err u205)
        )
    )
)

;; Access Policy Management
(define-public (create-access-policy
    (name (string-ascii 100))
    (resource-id uint)
    (role-id uint)
    (permissions (list 10 (string-ascii 50)))
    (conditions (string-ascii 300))
)
    (let
        (
            (new-policy-id (+ (var-get policy-nonce) u1))
            (resource-info (unwrap! (map-get? resources { resource-id: resource-id }) err-not-found))
            (role-info (unwrap! (map-get? roles { role-id: role-id }) err-role-not-found))
        )
        (asserts! (> (len name) u0) err-invalid-input)
        (asserts! (is-eq tx-sender (get owner resource-info)) err-unauthorized)
        
        (map-set access-policies
            { policy-id: new-policy-id }
            {
                name: name,
                resource-id: resource-id,
                role-id: role-id,
                permissions: permissions,
                conditions: conditions,
                created-by: tx-sender,
                created-at: stacks-block-height,
                active: true
            }
        )
        
        (var-set policy-nonce new-policy-id)
        (ok new-policy-id)
    )
)

;; Delegation Functions
(define-public (delegate-permissions
    (delegatee principal)
    (permission-list (list 10 (string-ascii 50)))
    (resource-list (list 5 uint))
    (duration uint)
)
    (let
        (
            (expires-at (+ stacks-block-height duration))
        )
        (asserts! (> duration u0) err-invalid-input)
        (asserts! (not (is-eq tx-sender delegatee)) err-invalid-input)
        
        (map-set delegation-rules
            { delegator: tx-sender, delegatee: delegatee }
            {
                permissions: permission-list,
                resources: resource-list,
                created-at: stacks-block-height,
                expires-at: expires-at,
                active: true
            }
        )
        
        (ok true)
    )
)

(define-public (revoke-delegation (delegatee principal))
    (let
        (
            (delegation (unwrap! (map-get? delegation-rules { delegator: tx-sender, delegatee: delegatee }) err-not-found))
        )
        (map-set delegation-rules
            { delegator: tx-sender, delegatee: delegatee }
            (merge delegation { active: false })
        )
        
        (ok true)
    )
)

;; Permission Definition
(define-public (define-permission
    (permission-name (string-ascii 50))
    (description (string-ascii 200))
    (resource-types (list 5 (string-ascii 50)))
)
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        
        (map-set permission-definitions
            { permission-name: permission-name }
            {
                description: description,
                resource-types: resource-types,
                created-at: stacks-block-height,
                active: true
            }
        )
        
        (ok true)
    )
)

;; Resource Lock/Unlock
(define-public (lock-resource (resource-id uint))
    (let
        (
            (resource-info (unwrap! (map-get? resources { resource-id: resource-id }) err-not-found))
        )
        (asserts! (is-eq tx-sender (get owner resource-info)) err-unauthorized)
        
        (map-set resources
            { resource-id: resource-id }
            (merge resource-info { locked: true })
        )
        
        (ok true)
    )
)

(define-public (unlock-resource (resource-id uint))
    (let
        (
            (resource-info (unwrap! (map-get? resources { resource-id: resource-id }) err-not-found))
        )
        (asserts! (is-eq tx-sender (get owner resource-info)) err-unauthorized)
        
        (map-set resources
            { resource-id: resource-id }
            (merge resource-info { locked: false })
        )
        
        (ok true)
    )
)

;; Helper Functions
(define-private (has-user-permission (user principal) (resource-id uint) (action (string-ascii 50)))
    (match (map-get? resources { resource-id: resource-id })
        resource-info
            ;; Check if user is resource owner
            (if (is-eq user (get owner resource-info))
                true
                ;; Check role-based permissions
                (check-role-permissions user resource-id action)
            )
        false
    )
)

(define-private (check-role-permissions (user principal) (resource-id uint) (action (string-ascii 50)))
    ;; Simplified role checking - in a full implementation, this would iterate through user roles
    ;; and check against policies and permissions
    (is-some (map-get? user-roles { user: user, role-id: u1 }))
)

;; Read-only Functions
(define-read-only (get-role (role-id uint))
    (map-get? roles { role-id: role-id })
)

(define-read-only (get-user-role (user principal) (role-id uint))
    (map-get? user-roles { user: user, role-id: role-id })
)

(define-read-only (get-resource (resource-id uint))
    (map-get? resources { resource-id: resource-id })
)

(define-read-only (get-access-policy (policy-id uint))
    (map-get? access-policies { policy-id: policy-id })
)

(define-read-only (get-permission (permission-name (string-ascii 50)))
    (map-get? permission-definitions { permission-name: permission-name })
)

(define-read-only (get-delegation (delegator principal) (delegatee principal))
    (map-get? delegation-rules { delegator: delegator, delegatee: delegatee })
)

(define-read-only (get-access-log (log-id uint))
    (map-get? access-logs { log-id: log-id })
)

(define-read-only (is-role-active (role-id uint))
    (match (map-get? roles { role-id: role-id })
        role-info (get active role-info)
        false
    )
)

(define-read-only (is-resource-locked (resource-id uint))
    (match (map-get? resources { resource-id: resource-id })
        resource-info (get locked resource-info)
        false
    )
)

(define-read-only (get-current-role-id)
    (var-get role-nonce)
)

(define-read-only (get-current-resource-id)
    (var-get resource-nonce)
)

(define-read-only (get-contract-owner)
    contract-owner
)

;; title: access-control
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

