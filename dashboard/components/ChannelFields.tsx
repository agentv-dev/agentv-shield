"use client";
import { useState } from "react";

const KINDS: [string, string][] = [["slack", "Slack"], ["teams", "Microsoft Teams"], ["email", "Email"], ["webhook", "Webhook (JSON)"], ["splunk", "Splunk HEC"], ["datadog", "Datadog Logs"]];
const SIEM = new Set(["webhook", "splunk", "datadog"]);

/** Channel settings; the fields follow the chosen type. */
export function ChannelFields() {
  const [kind, setKind] = useState("slack");
  return (
    <>
      <div className="row">
        <label>Type<select name="kind" value={kind} onChange={(e) => setKind(e.target.value)}>{KINDS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
        <label>Name<input name="name" maxLength={80} placeholder={KINDS.find((k) => k[0] === kind)![1]} /></label>
        <label>Send<select name="min_severity" key={kind} defaultValue={SIEM.has(kind) ? "all" : "pause"}>
          <option value="pause">High-risk actions</option><option value="warn">All flagged actions</option><option value="all">Every event (SIEM stream)</option></select></label>
      </div>
      {(kind === "slack" || kind === "teams" || kind === "webhook" || kind === "splunk") && (
        <label>{kind === "slack" ? "Incoming webhook URL" : kind === "teams" ? "Workflow webhook URL" : kind === "splunk" ? "HEC endpoint URL (…/services/collector/event)" : "URL"}
          <input name="url" type="url" required placeholder="https://" autoComplete="off" /></label>
      )}
      {kind === "webhook" && <label>Signing secret (optional; sent as an HMAC-SHA256 in X-AgentVShield-Signature)<input name="secret" autoComplete="off" /></label>}
      {kind === "splunk" && <label>HEC token<input name="token" required autoComplete="off" /></label>}
      {kind === "datadog" && (
        <div className="row">
          <label>Site<select name="site" defaultValue="datadoghq.com">{["datadoghq.com", "us3.datadoghq.com", "us5.datadoghq.com", "datadoghq.eu", "ap1.datadoghq.com", "ddog-gov.com"].map((s) => <option key={s}>{s}</option>)}</select></label>
          <label>API key<input name="api_key" required autoComplete="off" /></label>
        </div>
      )}
      {kind === "email" && <label>Recipients (comma separated)<input name="to" required placeholder="security@example.com" /></label>}
      {!SIEM.has(kind) || kind === "webhook" ? <label className="check"><input type="checkbox" name="weekly_report" defaultChecked={kind !== "webhook"} /> Also send the weekly risk report here</label> : null}
    </>
  );
}
