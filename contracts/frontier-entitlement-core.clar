;; frontier-entitlement-core

;; Global counter for total registered items
(define-data-var total-item-count uint u0)

;; Contract deployer serves as administrative principal
(define-constant ADMIN_PRINCIPAL tx-sender)

;; Storage mapping for item ownership records
(define-map item-records-storage
  { item-id: uint }
  {
    title-descriptor: (string-ascii 64),
    owner-principal: principal,
    quantity-amount: uint,
    registration-block: uint,
    region-code: (string-ascii 32),
    supplementary-data: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;; Access control mapping for view permissions
(define-map access-control-registry
  { item-id: uint, viewer-principal: principal }
  { 
    can-view: bool,
    authorized-by: principal,
    grant-block-height: uint
  }
)

;; Monitoring registry for stakeholder tracking
(define-map stakeholder-monitoring
  { stakeholder-principal: principal, item-id: uint }
  {
    monitoring-started: uint,
    last-check-block: uint
  }
)


;; Outcome indicators
(define-constant ERROR_NO_ENTRY_FOUND (err u301))
(define-constant ERROR_ENTRY_ALREADY_EXISTS (err u302))
(define-constant ERROR_INVALID_NAMING (err u303))
(define-constant ERROR_QUANTITY_OUT_OF_RANGE (err u304))
(define-constant ERROR_OWNER_MISMATCH (err u305))
(define-constant ERROR_REGION_FORMAT_ERROR (err u306))
(define-constant ERROR_UNAUTHORIZED_ACTION (err u307))
(define-constant ERROR_ACCESS_DENIED (err u308))
(define-constant ERROR_VERIFICATION_FAILED (err u309))
(define-constant ERROR_PRINCIPAL_INVALID (err u310))
(define-constant ERROR_ALREADY_MONITORED (err u311))
(define-constant ERROR_NOT_BEING_MONITORED (err u312))

;; Modify existing item details
(define-public (modify-item-details (item-id uint) (title (string-ascii 64)) (quantity uint) 
                                     (region (string-ascii 32)) (metadata (string-ascii 128)) 
                                     (categories (list 10 (string-ascii 32))))
  (let
    (
      (current-record (unwrap! (map-get? item-records-storage { item-id: item-id }) ERROR_NO_ENTRY_FOUND))
    )
    (asserts! (item-is-registered item-id) ERROR_NO_ENTRY_FOUND)
    (asserts! (is-eq (get owner-principal current-record) tx-sender) ERROR_OWNER_MISMATCH)
    (asserts! (> (len title) u0) ERROR_INVALID_NAMING)
    (asserts! (< (len title) u65) ERROR_INVALID_NAMING)
    (asserts! (> quantity u0) ERROR_QUANTITY_OUT_OF_RANGE)
    (asserts! (< quantity u1000000000) ERROR_QUANTITY_OUT_OF_RANGE)
    (asserts! (> (len region) u0) ERROR_REGION_FORMAT_ERROR)
    (asserts! (< (len region) u33) ERROR_REGION_FORMAT_ERROR)
    (asserts! (> (len metadata) u0) ERROR_INVALID_NAMING)
    (asserts! (< (len metadata) u129) ERROR_INVALID_NAMING)
    (asserts! (tags-array-valid categories) ERROR_INVALID_NAMING)

    (map-set item-records-storage
      { item-id: item-id }
      (merge current-record { 
        title-descriptor: title, 
        quantity-amount: quantity, 
        region-code: region, 
        supplementary-data: metadata, 
        category-tags: categories 
      })
    )
    (ok true)
  )
)

;; Transfer ownership to different principal
(define-public (transfer-ownership (item-id uint) (recipient-principal principal))
  (let
    (
      (current-record (unwrap! (map-get? item-records-storage { item-id: item-id }) ERROR_NO_ENTRY_FOUND))
    )
    (asserts! (item-is-registered item-id) ERROR_NO_ENTRY_FOUND)
    (asserts! (caller-owns-item item-id tx-sender) ERROR_OWNER_MISMATCH)
    (asserts! (not (is-eq recipient-principal tx-sender)) ERROR_VERIFICATION_FAILED)
    (asserts! (is-valid-principal recipient-principal) ERROR_PRINCIPAL_INVALID)

    (map-set item-records-storage
      { item-id: item-id }
      (merge current-record { owner-principal: recipient-principal })
    )

    (map-set access-control-registry
      { item-id: item-id, viewer-principal: recipient-principal }
      {
        can-view: true,
        authorized-by: tx-sender,
        grant-block-height: block-height
      }
    )
    (ok true)
  )
)

;; Administrative forced ownership transfer
(define-public (admin-force-transfer (item-id uint) (recipient-principal principal) (justification (string-ascii 64)))
  (let
    (
      (current-record (unwrap! (map-get? item-records-storage { item-id: item-id }) ERROR_NO_ENTRY_FOUND))
    )
    (asserts! (is-eq tx-sender ADMIN_PRINCIPAL) ERROR_OWNER_MISMATCH)
    (asserts! (item-is-registered item-id) ERROR_NO_ENTRY_FOUND)
    (asserts! (is-valid-principal recipient-principal) ERROR_PRINCIPAL_INVALID)
    (asserts! (> (len justification) u0) ERROR_INVALID_NAMING)
    (asserts! (< (len justification) u65) ERROR_INVALID_NAMING)
    (asserts! (not (is-eq recipient-principal (get owner-principal current-record))) ERROR_VERIFICATION_FAILED)

    (map-set item-records-storage
      { item-id: item-id }
      (merge current-record { owner-principal: recipient-principal })
    )

    (map-set access-control-registry
      { item-id: item-id, viewer-principal: recipient-principal }
      {
        can-view: true,
        authorized-by: ADMIN_PRINCIPAL,
        grant-block-height: block-height
      }
    )
    (ok true)
  )
)

;; Allow third party to view item
(define-public (authorize-viewer (item-id uint) (viewer principal))
  (let
    (
      (current-record (unwrap! (map-get? item-records-storage { item-id: item-id }) ERROR_NO_ENTRY_FOUND))
    )
    (asserts! (item-is-registered item-id) ERROR_NO_ENTRY_FOUND)
    (asserts! (caller-owns-item item-id tx-sender) ERROR_OWNER_MISMATCH)
    (asserts! (not (is-eq viewer tx-sender)) ERROR_VERIFICATION_FAILED)

    (map-set access-control-registry
      { item-id: item-id, viewer-principal: viewer }
      { 
        can-view: true,
        authorized-by: tx-sender,
        grant-block-height: block-height
      }
    )
    (ok true)
  )
)


;; Principal address validity checker
(define-private (is-valid-principal (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Category tag format validator
(define-private (tag-format-valid (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Complete category array validator
(define-private (tags-array-valid (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter tag-format-valid tags)) (len tags))
  )
)

;; Check if item exists in storage
(define-private (item-is-registered (item-id uint))
  (is-some (map-get? item-records-storage { item-id: item-id }))
)

;; Verify ownership of specific item
(define-private (caller-owns-item (item-id uint) (caller principal))
  (match (map-get? item-records-storage { item-id: item-id })
    record (is-eq (get owner-principal record) caller)
    false
  )
)

;; Verify viewing privileges for item
(define-private (caller-can-view (item-id uint) (caller principal))
  (match (map-get? access-control-registry { item-id: item-id, viewer-principal: caller })
    access-record (get can-view access-record)
    false
  )
)

;; Check monitoring status for item
(define-private (is-being-monitored (item-id uint) (stakeholder principal))
  (is-some (map-get? stakeholder-monitoring { stakeholder-principal: stakeholder, item-id: item-id }))
)

;; Create new item registration in ledger
(define-public (register-new-item (title (string-ascii 64)) (quantity uint) (region (string-ascii 32)) 
                                   (metadata (string-ascii 128)) (categories (list 10 (string-ascii 32))))
  (let
    (
      (next-item-id (+ (var-get total-item-count) u1))
    )
    (asserts! (> (len title) u0) ERROR_INVALID_NAMING)
    (asserts! (< (len title) u65) ERROR_INVALID_NAMING)
    (asserts! (> quantity u0) ERROR_QUANTITY_OUT_OF_RANGE)
    (asserts! (< quantity u1000000000) ERROR_QUANTITY_OUT_OF_RANGE)
    (asserts! (> (len region) u0) ERROR_REGION_FORMAT_ERROR)
    (asserts! (< (len region) u33) ERROR_REGION_FORMAT_ERROR)
    (asserts! (> (len metadata) u0) ERROR_INVALID_NAMING)
    (asserts! (< (len metadata) u129) ERROR_INVALID_NAMING)
    (asserts! (tags-array-valid categories) ERROR_INVALID_NAMING)

    (map-insert item-records-storage
      { item-id: next-item-id }
      {
        title-descriptor: title,
        owner-principal: tx-sender,
        quantity-amount: quantity,
        registration-block: block-height,
        region-code: region,
        supplementary-data: metadata,
        category-tags: categories
      }
    )

    (map-insert access-control-registry
      { item-id: next-item-id, viewer-principal: tx-sender }
      { 
        can-view: true,
        authorized-by: tx-sender,
        grant-block-height: block-height
      }
    )
    (var-set total-item-count next-item-id)
    (ok next-item-id)
  )
)

;; Remove third party viewing privileges
(define-public (remove-viewer-authorization (item-id uint) (viewer principal))
  (let
    (
      (current-record (unwrap! (map-get? item-records-storage { item-id: item-id }) ERROR_NO_ENTRY_FOUND))
      (access-record (unwrap! (map-get? access-control-registry { item-id: item-id, viewer-principal: viewer }) ERROR_OWNER_MISMATCH))
    )
    (asserts! (item-is-registered item-id) ERROR_NO_ENTRY_FOUND)
    (asserts! (caller-owns-item item-id tx-sender) ERROR_OWNER_MISMATCH)
    (asserts! (not (is-eq viewer tx-sender)) ERROR_VERIFICATION_FAILED)

    (map-delete access-control-registry { item-id: item-id, viewer-principal: viewer })
    (if (is-being-monitored item-id viewer)
      (map-delete stakeholder-monitoring { stakeholder-principal: viewer, item-id: item-id })
      true
    )
    (ok true)
  )
)


