-- v2 typed SQL queries: additive Sms variant on DeliveryTarget preserving all v1 rows and JSON unions

-- type: AccountTier = [Free, Pro({ seats : I64 }), Enterprise({ org : Str, sso : Bool })]
-- type: WebhookMeta = { timeout_ms : I64, verify_tls : Bool }

-- union: DeliveryTarget on notifications by kind
--   | Noop = "noop"
--   | Email = "email" { to: email_to Str, subject: email_subject NullStr }
--   | Webhook = "webhook" { url: webhook_url Str, retries: webhook_retries I64, active: webhook_active Bool, meta: webhook_meta_json NullJson(WebhookMeta) }
--   | Sms = "sms" { phone: sms_phone Str, urgent: sms_urgent Bool }

-- name: create_account :one_exec
-- doc: Insert an account carrying a JSON-column tag union.
-- param: slug Str
-- param: tier Json(AccountTier)
-- col: tier_json Json(AccountTier)
INSERT INTO accounts (slug, tier_json)
VALUES (:slug, json(:tier))
RETURNING id, slug, tier_json;

-- name: set_account_default :exec
-- doc: Point an account at a default notification row.
-- param: account_id I64
-- param: notification_id NullI64
UPDATE accounts
SET default_notification_id = :notification_id
WHERE id = :account_id;

-- name: get_account_with_default :one
-- doc: Fetch an account (JSON tag union) and its optional default notification (LEFT JOIN NullUnion).
-- param: account_id I64
-- col: tier_json Json(AccountTier)
-- col: default_target NullUnion(DeliveryTarget)
SELECT
    a.id,
    a.slug,
    a.tier_json,
    n.kind,
    n.email_to,
    n.email_subject,
    n.webhook_url,
    n.webhook_retries,
    n.webhook_active,
    n.webhook_meta_json,
    n.sms_phone,
    n.sms_urgent
FROM accounts a
LEFT JOIN notifications n ON n.id = a.default_notification_id
WHERE a.id = :account_id;

-- name: create_notification :one_exec
-- doc: Safely insert any variant of v2 DeliveryTarget into normalized columns.
-- param: account_id I64
-- param: target Union(DeliveryTarget)
-- col: target Union(DeliveryTarget)
INSERT INTO notifications (
    account_id,
    kind,
    email_to,
    email_subject,
    webhook_url,
    webhook_retries,
    webhook_active,
    webhook_meta_json,
    sms_phone,
    sms_urgent
)
VALUES (
    :account_id,
    :kind,
    :email_to,
    :email_subject,
    :webhook_url,
    :webhook_retries,
    :webhook_active,
    :webhook_meta_json,
    :sms_phone,
    :sms_urgent
)
RETURNING
    id,
    account_id,
    kind,
    email_to,
    email_subject,
    webhook_url,
    webhook_retries,
    webhook_active,
    webhook_meta_json,
    sms_phone,
    sms_urgent,
    created_at;

-- name: get_notification :one
-- doc: Fetch a single notification with its collapsed v2 DeliveryTarget union.
-- param: id I64
-- col: target Union(DeliveryTarget)
SELECT
    id,
    account_id,
    kind,
    email_to,
    email_subject,
    webhook_url,
    webhook_retries,
    webhook_active,
    webhook_meta_json,
    sms_phone,
    sms_urgent,
    created_at
FROM notifications
WHERE id = :id;

-- name: get_target_only :one
-- doc: Fetch only the normalized union columns as a whole-row v2 DeliveryTarget.
-- param: id I64
-- row: Union(DeliveryTarget)
SELECT
    kind,
    email_to,
    email_subject,
    webhook_url,
    webhook_retries,
    webhook_active,
    webhook_meta_json,
    sms_phone,
    sms_urgent
FROM notifications
WHERE id = :id;

-- name: list_account_notifications :many(3)
-- doc: List up to 3 notifications for an account (fails with LimitExceeded if >3 match).
-- param: account_id I64
-- col: target Union(DeliveryTarget)
SELECT
    id,
    account_id,
    kind,
    email_to,
    email_subject,
    webhook_url,
    webhook_retries,
    webhook_active,
    webhook_meta_json,
    sms_phone,
    sms_urgent,
    created_at
FROM notifications
WHERE account_id = :account_id
ORDER BY id ASC;

-- name: list_all_notifications :many(50)
-- doc: List all notifications across all accounts up to cap 50.
-- col: target Union(DeliveryTarget)
SELECT
    id,
    account_id,
    kind,
    email_to,
    email_subject,
    webhook_url,
    webhook_retries,
    webhook_active,
    webhook_meta_json,
    sms_phone,
    sms_urgent,
    created_at
FROM notifications
ORDER BY id ASC;

-- name: update_notification_target :one_exec
-- doc: Transition one notification row to another v2 variant using prefixed union parameters.
-- param: id I64
-- param: next Union(DeliveryTarget)
-- col: target Union(DeliveryTarget)
UPDATE notifications
SET
    kind = :next_kind,
    email_to = :next_email_to,
    email_subject = :next_email_subject,
    webhook_url = :next_webhook_url,
    webhook_retries = :next_webhook_retries,
    webhook_active = :next_webhook_active,
    webhook_meta_json = :next_webhook_meta_json,
    sms_phone = :next_sms_phone,
    sms_urgent = :next_sms_urgent
WHERE id = :id
RETURNING
    id,
    account_id,
    kind,
    email_to,
    email_subject,
    webhook_url,
    webhook_retries,
    webhook_active,
    webhook_meta_json,
    sms_phone,
    sms_urgent,
    created_at;

-- name: update_account_notifications_one :one_exec
-- doc: Update notifications for an account expecting at most 1 row (rolls back if >1 match).
-- param: account_id I64
-- param: target Union(DeliveryTarget)
-- col: target Union(DeliveryTarget)
UPDATE notifications
SET
    kind = :kind,
    email_to = :email_to,
    email_subject = :email_subject,
    webhook_url = :webhook_url,
    webhook_retries = :webhook_retries,
    webhook_active = :webhook_active,
    webhook_meta_json = :webhook_meta_json,
    sms_phone = :sms_phone,
    sms_urgent = :sms_urgent
WHERE account_id = :account_id
RETURNING
    id,
    account_id,
    kind,
    email_to,
    email_subject,
    webhook_url,
    webhook_retries,
    webhook_active,
    webhook_meta_json,
    sms_phone,
    sms_urgent,
    created_at;

-- name: update_account_notifications_capped :many_exec(2)
-- doc: Update up to 2 notifications for an account (rolls back if >2 match).
-- param: account_id I64
-- param: target Union(DeliveryTarget)
-- col: target Union(DeliveryTarget)
UPDATE notifications
SET
    kind = :kind,
    email_to = :email_to,
    email_subject = :email_subject,
    webhook_url = :webhook_url,
    webhook_retries = :webhook_retries,
    webhook_active = :webhook_active,
    webhook_meta_json = :webhook_meta_json,
    sms_phone = :sms_phone,
    sms_urgent = :sms_urgent
WHERE account_id = :account_id
RETURNING
    id,
    account_id,
    kind,
    email_to,
    email_subject,
    webhook_url,
    webhook_retries,
    webhook_active,
    webhook_meta_json,
    sms_phone,
    sms_urgent,
    created_at;
