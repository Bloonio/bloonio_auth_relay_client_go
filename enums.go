package authrelay

// Wire header names shared with the relay middleware. Constants live here
// (rather than inline) so callers can override them in custom transports
// or reuse them when verifying inbound callbacks.
const (
	HeaderTenantID  = "X-Bloonio-Tenant-Id"
	HeaderTimestamp = "X-Bloonio-Timestamp"
	HeaderSignature = "X-Bloonio-Signature"
	// HeaderQRPollToken carries the QR-login poll token. Sent on the
	// GET to /qr-login/poll so the token never appears in query strings
	// or server logs.
	HeaderQRPollToken = "X-QR-Poll-Token"
)

// SudoActionType is the validation method rendered on the user's
// approval screen. Wire values are camelCase for compatibility with the
// existing bloonio_apps_api custom_type semantics.
type SudoActionType string

const (
	SudoActionGoldenNumber SudoActionType = "goldenNumber"
	SudoActionTOTP         SudoActionType = "totp"
	SudoActionLocalAuth    SudoActionType = "localAuth"
)

// SecurityAlertKind is the severity bucket for passive informational
// pushes (no Approve/Deny — notification-tray rows).
type SecurityAlertKind string

const (
	AlertKindSignIn   SecurityAlertKind = "sign_in"
	AlertKindSecurity SecurityAlertKind = "security"
	AlertKindInfo     SecurityAlertKind = "info"
)

// ValidationMode controls how many actors must approve and from where.
// v1 ships SINGLE_ACTOR; the other variants are reserved for v2/v3 and
// not yet wired up in the relay.
type ValidationMode string

const (
	ValidationModeSingleActor ValidationMode = "single_actor"
	ValidationModeGroupQuorum ValidationMode = "group_quorum"
	ValidationModeDelegated   ValidationMode = "delegated"
	ValidationModeCrossOrg    ValidationMode = "cross_org"
	ValidationModeInterOrg    ValidationMode = "inter_org"
)

// AccessType is the validator-set scoping flag. Mirrors the auth_api
// ESudoActionAccessTypeFlag enum.
type AccessType string

const (
	AccessGlobal    AccessType = "global"
	AccessGrouped   AccessType = "grouped"
	AccessDelegated AccessType = "delegated"
)

// InstructionStatus is the lifecycle state of a sudo instruction.
type InstructionStatus string

const (
	InstructionPending   InstructionStatus = "pending"
	InstructionValidated InstructionStatus = "validated"
	InstructionDenied    InstructionStatus = "denied"
	InstructionExpired   InstructionStatus = "expired"
)

// OutcomeDecision is the decision carried by an approval outcome
// callback (see OutcomeEvent).
type OutcomeDecision string

const (
	OutcomeApproved OutcomeDecision = "approved"
	OutcomeRejected OutcomeDecision = "rejected"
)

// DataType is the display-rendering hint for a ValidationField value.
// The Flutter app reads this to format each field appropriately
// (currency formatter, IBAN masking, datetime in local tz, etc.). Wire
// values are stable — do NOT rename existing entries.
type DataType string

const (
	// Money
	DataTypeCurrencyUSD     DataType = "CURRENCY_USD"
	DataTypeCurrencyGeneric DataType = "CURRENCY_GENERIC"

	// Identity / parties
	DataTypePartyName              DataType = "PARTY_NAME"
	DataTypeEmail                  DataType = "EMAIL"
	DataTypePhoneMasked            DataType = "PHONE_MASKED"
	DataTypeIdentityDocumentMasked DataType = "IDENTITY_DOCUMENT_MASKED"
	DataTypeAddress                DataType = "ADDRESS"
	DataTypeEntityRef              DataType = "ENTITY_REF" // value is JSON: {id, label, avatar_url?}

	// Banking
	DataTypeIBANMasked DataType = "IBAN_MASKED"

	// Time
	DataTypeDatetimeLocal DataType = "DATETIME_LOCAL"
	DataTypeDate          DataType = "DATE"

	// Numeric
	DataTypePercentage DataType = "PERCENTAGE"
	DataTypeQuantity   DataType = "QUANTITY"

	// Other
	DataTypeURL      DataType = "URL"
	DataTypeBoolean  DataType = "BOOLEAN"
	DataTypeRawText  DataType = "RAW_TEXT"
	DataTypeJSONBlob DataType = "JSON_BLOB"

	// Pseudo-type — inline alert banner above the fields list.
	DataTypeWarningBanner DataType = "WARNING_BANNER"
)

// QRPollState is the discriminator returned by /qr-login/poll. The
// `Approved` case is terminal and carries the LOGIN token bundle in
// the response data; `Pending` and `Scanned` mean keep polling.
type QRPollState string

const (
	QRPollPending  QRPollState = "pending"
	QRPollScanned  QRPollState = "scanned"
	QRPollApproved QRPollState = "approved"
)
