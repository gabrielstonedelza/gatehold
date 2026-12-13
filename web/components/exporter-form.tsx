"use client";

import { type ReactNode, useId, useState } from "react";

import { EntryForm } from "@/components/credentials";
import { Field, Input, Select, Switch, Textarea } from "@/components/ui/field";
import { useToast } from "@/components/ui/toast";
import { call } from "@/lib/api";
import { words } from "@/lib/format";
import { type Exporter, type ExporterType, SEVERITIES, type Subject } from "@/lib/types";
import { useQueryClient } from "@tanstack/react-query";

export const TYPES: Record<ExporterType, { name: string; about: string }> = {
  webhook: { name: "Webhook", about: "Posts JSON to an address, such as that of a SOAR or a chat" },
  hec: { name: "Splunk", about: "Posts to a Splunk HTTP Event Collector" },
  cef: { name: "Syslog (CEF)", about: "For most SIEMs" },
  jsonl: { name: "JSON Lines file", about: "Writes a file on the server, for a log shipper" },
};

const SUBJECTS: { subject: Subject; name: string; about: string }[] = [
  { subject: "detections", name: "Detections", about: "New ones, and changes to them" },
  { subject: "cases", name: "Cases", about: "New ones, and changes to them" },
  { subject: "messages", name: "Messages", about: "Every call of every agent, without content. This can be a lot" },
];

export function Toggle({ label, hint, ...props }: { label: string; hint?: ReactNode; name?: string; defaultChecked?: boolean; checked?: boolean; onCheckedChange?: (on: boolean) => void }) {
  const id = useId();
  return (
    <div className="flex items-start gap-3">
      <Switch id={id} aria-describedby={hint ? `${id}-hint` : undefined} {...props} />
      <div className="min-w-0">
        <label htmlFor={id} className="block text-primary">{label}</label>
        {hint && <p id={`${id}-hint`} className="text-xs text-muted">{hint}</p>}
      </div>
    </div>
  );
}

export function ExporterForm({ exporter, onDone }: { exporter: Exporter | null; onDone: () => void }) {
  const toast = useToast();
  const client = useQueryClient();
  const [type, setType] = useState<ExporterType>(exporter?.type ?? "webhook");
  const [protocol, setProtocol] = useState(String(exporter?.config.protocol ?? "tls"));
  const stored = (name: string) => exporter?.credentials.includes(name) ?? false;
  const before = (name: string) => String(exporter?.config[name] ?? "");
  const kept = (name: string, hint?: string) => (stored(name) ? "One is stored. Leave this empty to keep it." : hint);

  const save = async (values: Record<string, string>) => {
    const config: Record<string, unknown> = { type };
    for (const name of FIELDS[type]) {
      const value = values[name]?.trim() ?? "";
      if (value) config[name] = name === "port" ? Number(value) : value;
      // Credentials are not shown, so an empty field does not mean that there should be none.
      else if (!stored(name) && exporter) config[name] = null;
    }
    if (type !== "jsonl") config.insecure = values.insecure === "on";
    await call(exporter ? `exporters/${exporter.id}` : "exporters", {
      method: exporter ? "PUT" : "POST",
      json: {
        name: values.name,
        config,
        enabled: exporter?.enabled ?? true,
        subjects: SUBJECTS.map(({ subject }) => subject).filter((subject) => values[subject] === "on"),
        min_severity: values.min_severity,
        include_excerpts: values.include_excerpts === "on",
      },
    });
    void client.invalidateQueries();
    toast(exporter ? "Exporter changed." : "Exporter added. Send a test event to check it.");
    onDone();
  };

  const secure = type === "webhook" || type === "hec" || (type === "cef" && protocol === "tls");
  return (
    <EntryForm action={exporter ? "Save" : "Add exporter"} onSubmit={save}>
      <Field label="Type" hint={TYPES[type].about}>
        {(props) => (
          <Select {...props} className="w-full" value={type} disabled={exporter !== null} onChange={(event) => setType(event.target.value as ExporterType)}>
            {Object.entries(TYPES).map(([id, { name }]) => <option key={id} value={id}>{name}</option>)}
          </Select>
        )}
      </Field>
      <Field label="Name">{(props) => <Input {...props} name="name" required maxLength={100} defaultValue={exporter?.name} placeholder="Security team" />}</Field>

      {type === "webhook" && (
        <>
          <Field label="Address" hint={stored("url") ? `Stored, and sends to ${exporter?.target}. Leave this empty to keep it.` : "Kept secret, because many services put a credential in it."}>
            {(props) => <Input {...props} name="url" type="url" required={!stored("url")} autoComplete="off" placeholder="https://hooks.example.com/gatehold" />}
          </Field>
          <Field label="Authorization header (optional)" hint={kept("authorization", "For example: Bearer, a space and a token.")}>
            {(props) => <Input {...props} name="authorization" type="password" autoComplete="off" />}
          </Field>
          <Field label="Signing secret (optional)" hint={kept("signing_secret", "Lets the receiver check that a request comes from Gatehold.")}>
            {(props) => <Input {...props} name="signing_secret" type="password" autoComplete="off" />}
          </Field>
        </>
      )}
      {type === "hec" && (
        <>
          <Field label="Address">{(props) => <Input {...props} name="url" type="url" required autoComplete="off" defaultValue={before("url")} placeholder="https://splunk.example.com:8088" />}</Field>
          <Field label="Token" hint={kept("token")}>{(props) => <Input {...props} name="token" type="password" required={!stored("token")} autoComplete="off" />}</Field>
          <Field label="Index (optional)" hint="If empty, the default index of the token.">{(props) => <Input {...props} name="index" autoComplete="off" defaultValue={before("index")} />}</Field>
        </>
      )}
      {type === "cef" && (
        <>
          <div className="grid grid-cols-[1fr_96px] gap-3">
            <Field label="Host">{(props) => <Input {...props} name="host" required autoComplete="off" defaultValue={before("host")} placeholder="siem.example.com" />}</Field>
            <Field label="Port">{(props) => <Input {...props} name="port" type="number" min={1} max={65535} required defaultValue={before("port") || 6514} />}</Field>
          </div>
          <Field label="Protocol" hint={protocol === "tls" ? "Encrypted." : "Not encrypted: anyone on the way can read it. Use this only inside a network that you trust."}>
            {(props) => (
              <Select {...props} name="protocol" className="w-full" value={protocol} onChange={(event) => setProtocol(event.target.value)}>
                <option value="tls">TLS</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </Select>
            )}
          </Field>
        </>
      )}
      {type === "jsonl" && (
        <Field label="File name" hint="In the exports directory of the server. It is rotated at 100 MB, and five older files are kept.">
          {(props) => <Input {...props} name="file" required defaultValue={before("file")} pattern="[A-Za-z0-9_\-][A-Za-z0-9._\-]*\.jsonl" placeholder="gatehold.jsonl" />}
        </Field>
      )}

      <fieldset className="space-y-3 border-t border-subtle pt-4">
        <legend className="sr-only">What to send</legend>
        {SUBJECTS.map(({ subject, name, about }) => <Toggle key={subject} name={subject} label={name} hint={about} defaultChecked={exporter ? exporter.subjects.includes(subject) : subject !== "messages"} />)}
        <Field label="From severity">
          {(props) => (
            <Select {...props} name="min_severity" className="w-full" defaultValue={exporter?.min_severity ?? "info"}>
              {[...SEVERITIES].reverse().map((one) => <option key={one} value={one}>{one === "info" ? "Any" : words(one)}</option>)}
            </Select>
          )}
        </Field>
        <Toggle name="include_excerpts" label="Include excerpts" hint="The part of a message that gave rise to a detection. Secrets that Gatehold recognizes are removed, but other private text may remain." defaultChecked={exporter?.include_excerpts} />
      </fieldset>

      {secure && (
        <details className="border-t border-subtle pt-4" open={exporter?.config.insecure === true || undefined}>
          <summary className="cursor-pointer rounded-control text-primary">Certificates</summary>
          <div className="mt-3 space-y-4">
            <Field label="Certificate to trust (optional)" hint="In PEM format. For a receiver whose certificate was made by your organization.">
              {(props) => <Textarea {...props} name="ca_certificates" rows={4} className="font-mono text-xs" spellCheck={false} defaultValue={before("ca_certificates")} placeholder="-----BEGIN CERTIFICATE-----" />}
            </Field>
            <Toggle name="insecure" label="Do not protect the connection" hint="Accepts any certificate, or none. Others could read what is sent, the credentials too. Only for tests." defaultChecked={exporter?.config.insecure === true} />
          </div>
        </details>
      )}
    </EntryForm>
  );
}

const FIELDS: Record<ExporterType, string[]> = {
  webhook: ["url", "authorization", "signing_secret", "ca_certificates"],
  hec: ["url", "token", "index", "ca_certificates"],
  cef: ["host", "port", "protocol", "ca_certificates"],
  jsonl: ["file"],
};
