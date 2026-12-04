//! Cloud metadata potentially exposed.
//!
//! Ported from OWASP ZAP's `CloudMetadataScanRule` (zap-extensions
//! `ascanrules`, plugin 90034, Apache-2.0) by way of brainproxy's
//! `scan/active/rules/probes/cloud_metadata.rs` (Apache-2.0).
//!
//! The request goes to the scanned host through the bound probe (the
//! connection stays inside scope); only the Host header names the metadata
//! service, as in ZAP. Nothing is sent to 169.254.169.254 itself.

use oxytalon_model::{Confidence, Severity};

use super::common::{base_path_query, is_success, with_request_line};
use crate::raw::{method, set_header};
use crate::rule::{AlertDef, Cx};

static ALERT: AlertDef = AlertDef {
    alert_ref: "90034",
    name: "Cloud Metadata Potentially Exposed",
    severity: Severity::High,
    confidence: Confidence::Medium,
    cwe: 1230,
    wasc: 0,
    description: "The Cloud Metadata Attack attempts to abuse a misconfigured NGINX server in order to access the \
        instance metadata maintained by cloud service providers such as AWS, GCP and Azure.\nAll of these providers \
        provide metadata via an internal unroutable IP address '169.254.169.254' - this can be exposed by \
        incorrectly configured NGINX servers and accessed by using this IP address in the Host header field.",
    solution: "Do not trust any user data in NGINX configs. In this case it is probably the use of the $host \
        variable which is set from the 'Host' header and can be controlled by an attacker.",
    references: &["https://blog.nginx.org/blog/trust-no-one-perils-of-trusting-user-input"],
};

static ALERTS: [&AlertDef; 1] = [&ALERT];

const OTHER_INFO: &str = "Based on the successful response status code cloud metadata may have been returned in the \
    response. Check the response data to see if any cloud metadata has been returned.\nThe meta data returned can \
    include information that would allow an attacker to completely compromise the system.";

struct Endpoint {
    host: &'static str,
    path: &'static str,
    headers: &'static [(&'static str, &'static str)],
}

struct Provider {
    endpoints: &'static [Endpoint],
    indicators: &'static [&'static str],
}

const GOOGLE: &[(&str, &str)] = &[("Metadata-Flavor", "Google")];
const ORACLE: &[(&str, &str)] = &[("Authorization", "Bearer Oracle")];

static PROVIDERS: &[Provider] = &[
    // AWS
    Provider {
        endpoints: &[
            Endpoint {
                host: "169.254.169.254",
                path: "/latest/meta-data/",
                headers: &[],
            },
            Endpoint {
                host: "aws.zaproxy.org",
                path: "/latest/meta-data/",
                headers: &[],
            },
        ],
        indicators: &[
            "ami-id\n",
            "instance-id\n",
            "local-hostname\n",
            "public-hostname\n",
        ],
    },
    // GCP
    Provider {
        endpoints: &[
            Endpoint {
                host: "169.254.169.254",
                path: "/computeMetadata/v1/",
                headers: GOOGLE,
            },
            Endpoint {
                host: "metadata.google.internal",
                path: "/computeMetadata/v1/",
                headers: GOOGLE,
            },
        ],
        indicators: &[
            "project-id\n",
            "zone\n",
            "machineType\n",
            "machine-type\n",
            "hostname\n",
        ],
    },
    // OCI
    Provider {
        endpoints: &[
            Endpoint {
                host: "169.254.169.254",
                path: "/opc/v1/instance/",
                headers: &[],
            },
            Endpoint {
                host: "metadata.oraclecloud.com",
                path: "/opc/v1/instance/",
                headers: &[],
            },
            Endpoint {
                host: "169.254.169.254",
                path: "/opc/v2/instance/",
                headers: ORACLE,
            },
            Endpoint {
                host: "metadata.oraclecloud.com",
                path: "/opc/v2/instance/",
                headers: ORACLE,
            },
        ],
        indicators: &[
            "\"oci",
            "\"instance\"",
            "\"availabilityDomain\"",
            "\"region",
        ],
    },
    // Alibaba Cloud
    Provider {
        endpoints: &[
            Endpoint {
                host: "100.100.100.200",
                path: "/latest/meta-data/",
                headers: &[],
            },
            Endpoint {
                host: "alibaba.zaproxy.org",
                path: "/latest/meta-data/",
                headers: &[],
            },
        ],
        indicators: &["image-id\n", "instance-id\n", "hostname\n", "region-id\n"],
    },
    // Azure
    Provider {
        endpoints: &[Endpoint {
            host: "169.254.169.254",
            path: "/metadata/instance",
            headers: &[("Metadata", "true")],
        }],
        indicators: &["\"compute\"", "\"network\"", "\"osType\"", "\"vmSize\""],
    },
    // IBM Cloud
    Provider {
        endpoints: &[Endpoint {
            host: "169.254.169.254",
            path: "/metadata/v1",
            headers: &[("Metadata-Flavor", "ibm"), ("Accept", "application/json")],
        }],
        indicators: &["\"compute\"", "\"network\"", "\"vm_id\"", "\"os_type\""],
    },
    // OpenStack
    Provider {
        endpoints: &[Endpoint {
            host: "169.254.169.254",
            path: "/openstack/latest/meta_data.json",
            headers: &[],
        }],
        indicators: &["\"uuid\"", "\"meta\"", "\"public_keys\""],
    },
];

/// The indicator found in a metadata response body, if any.
fn indicator(provider: &Provider, body: &str) -> Option<&'static str> {
    provider
        .indicators
        .iter()
        .copied()
        .find(|i| body.contains(i))
}

/// The base path replaced by the endpoint path, keeping the query (ZAP `setPath`).
fn endpoint_target(base_path_query: &str, path: &str) -> String {
    match base_path_query.split_once('?') {
        Some((_, q)) => format!("{path}?{q}"),
        None => path.to_string(),
    }
}

async fn run(cx: &Cx<'_>) {
    let pq = base_path_query(cx);
    let m = method(cx.base_request());
    for provider in PROVIDERS {
        for ep in provider.endpoints {
            if cx.stopped() {
                return;
            }
            let raw = with_request_line(cx.base_request(), &m, &endpoint_target(&pq, ep.path));
            let mut req = set_header(&raw, "Host", ep.host);
            for (k, v) in ep.headers {
                req = set_header(&req, k, v);
            }
            let Ok(resp) = cx.send(req).await else {
                continue;
            };
            if !is_success(&resp) || resp.body.is_empty() {
                continue;
            }
            if let Some(ind) = indicator(provider, resp.body_str()) {
                cx.report(
                    ALERT
                        .raise(None::<String>, ind)
                        .payload(ep.host)
                        .other_info(OTHER_INFO),
                    &resp,
                );
                return;
            }
        }
    }
}

probe_rule!(CloudMetadata, "active/cloud-metadata", "Cloud Metadata Potentially Exposed", zap: 90034, cwe: 1230,
    wasc: 0, Misconfiguration, Host, ALERTS, run);

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

    #[tokio::test]
    async fn proxied_metadata_is_found() {
        let (f, sent) = run_with(
            &CloudMetadata,
            get("/"),
            html(200, "home"),
            crate::policy::Strength::Medium,
            |r| {
                if r.header("host").as_deref() == Some("169.254.169.254")
                    && r.path() == "/latest/meta-data/"
                {
                    text(200, "ami-id\ninstance-id\nlocal-hostname\n")
                } else {
                    html(200, "home")
                }
            },
        )
        .await;
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].evidence, "ami-id\n");
        // Only the Host header names the metadata service; the request goes through the probe.
        assert!(sent[0].contains("\r\nHost: 169.254.169.254\r\n"));
    }

    #[tokio::test]
    async fn ordinary_server_is_quiet() {
        let f = scan_page(&CloudMetadata, "/", |_| html(200, "home")).await;
        assert!(f.is_empty());
    }
}
