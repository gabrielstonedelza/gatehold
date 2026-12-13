"use client";

import { Card, Page, Snippet } from "@/components/layout";

export default function Integrations() {
  return (
    <Page title="Integrations" about="Where Gatehold sends what it finds.">
      <Card title="Not in this version yet" className="max-w-3xl">
        <p>Webhooks, syslog (CEF), Splunk and JSON Lines files will be set up here, each with a test event.</p>
        <p className="mt-4 mb-2">Until then, scripts can read detections from the API, with the administrator token:</p>
        <Snippet text={'curl -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:7470/api/detections?status=open"'} />
      </Card>
    </Page>
  );
}
