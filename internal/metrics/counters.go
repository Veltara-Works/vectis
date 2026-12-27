package metrics

import "github.com/prometheus/client_golang/prometheus"

// Counters and histograms for real-time metrics (incremented in hot paths).
var (
	EmailsSent = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "emails_sent_total",
		Help:      "Total outbound emails sent via the API",
	})

	EmailsReceived = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "emails_received_total",
		Help:      "Total inbound emails received (notified via Postfix hook)",
	})

	EmailsSpam = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "emails_spam_total",
		Help:      "Total inbound emails classified as spam by Rspamd",
	})

	EmailsDelivered = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "emails_delivered_total",
		Help:      "Total outbound emails successfully delivered to the remote MTA (parsed from Postfix log)",
	})

	EmailsBounced = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "emails_bounced_total",
		Help:      "Total outbound emails that bounced at the remote MTA (parsed from Postfix log)",
	})

	EmailsSendSuspended = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "emails_send_suspended_total",
		Help:      "Total sends blocked by abuse detection (auto-suspend)",
	})

	SubmissionPolicyRejects = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "submission_policy_rejects_total",
		Help:      "Total authenticated-submission (587/465) sends rejected by the Postfix policy server",
	}, []string{"reason"}) // "suspended", "sender_mismatch", "rate_limit", "warmup_limit"

	SubmissionSenderMismatches = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "submission_sender_mismatches_total",
		Help:      "Total authenticated-submission messages whose sender isn't an address of the login used",
	}, []string{"refused"})

	WarmupDeferrals = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "warmup_deferrals_total",
		Help:      "Total outbound messages refused or deferred because the IP warmup daily limit was reached",
	}, []string{"path"}) // "api" (429), "submission" (452)

	WebhookDeliveries = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "webhook_deliveries_total",
		Help:      "Total webhook delivery attempts",
	}, []string{"status"}) // "success", "failed"

	APIRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "api_requests_total",
		Help:      "Total API requests",
	}, []string{"method", "status_class"}) // method=GET/POST, status_class=2xx/4xx/5xx

	BatchMessagesSent = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "batch_messages_sent_total",
		Help:      "Total messages sent via the batch sending API",
	})

	FBLComplaints = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "fbl_complaints_total",
		Help:      "Total FBL (feedback loop) complaints received",
	})

	InboundAsyncDropped = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "inbound_async_dropped_total",
		Help:      "Inbound async tasks (full webhook / ARF) dropped because the in-flight byte budget was exhausted (#120 DoS bound)",
	}, []string{"task"}) // "mail.received.full", "arf"

	RBLListings = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "rbl_listings_current",
		Help:      "Number of RBL/DNSBL listings for server IPs",
	})

	EmailOpens = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "email_opens_total",
		Help:      "Total email open events tracked via pixel",
	})

	EmailClicks = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "email_clicks_total",
		Help:      "Total email click events tracked via redirect",
	})
)

func init() {
	prometheus.MustRegister(
		EmailsSent,
		EmailsReceived,
		EmailsSpam,
		EmailsDelivered,
		EmailsBounced,
		EmailsSendSuspended,
		SubmissionPolicyRejects,
		SubmissionSenderMismatches,
		WarmupDeferrals,
		WebhookDeliveries,
		APIRequests,
		BatchMessagesSent,
		FBLComplaints,
		InboundAsyncDropped,
		RBLListings,
		EmailOpens,
		EmailClicks,
	)
}
