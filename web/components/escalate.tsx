"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { call, useAction, useApi } from "@/lib/api";
import { useMe } from "@/lib/me";
import type { Case, CaseDetail, Detection, Person } from "@/lib/types";

import { Button } from "./ui/button";
import { Field, Input, Select } from "./ui/field";
import { Dialog } from "./ui/overlay";

/** Opens a case about detections, or adds them to one. */
export function Escalate({ detections, onClose }: { detections: Pick<Detection, "id" | "title">[]; onClose: (done: boolean) => void }) {
  const router = useRouter();
  const me = useMe();
  const people = useApi<Person[]>("cases/assignees").data ?? [];
  const cases = (useApi<Case[]>("cases?limit=200").data ?? []).filter(({ status }) => status !== "closed" && status !== "resolved");
  const [target, setTarget] = useState("");
  const [title, setTitle] = useState(detections[0]?.title ?? "");
  const [assignee, setAssignee] = useState(me.id ?? "");
  const save = useAction(
    async () => {
      const detection_ids = detections.map(({ id }) => id);
      if (target) return call<CaseDetail>(`cases/${target}/detections`, { method: "POST", json: { detection_ids } });
      const made = await call<CaseDetail>("cases", { method: "POST", json: { title, detection_ids } });
      if (assignee) await call(`cases/${made.id}`, { method: "PATCH", json: { assignee } });
      return made;
    },
    {
      done: (found) => {
        onClose(true);
        router.push(`/cases/${found.id}`);
      },
    },
  );
  return (
    <Dialog
      open
      onClose={() => onClose(false)}
      title={detections.length === 1 ? "Escalate to a case" : `Escalate ${detections.length} detections to a case`}
      footer={
        <>
          <Button onClick={() => onClose(false)}>Cancel</Button>
          <Button variant="primary" disabled={save.isPending || (!target && !title.trim())} onClick={() => save.mutate()}>
            {target ? "Add to case" : "Create case"}
          </Button>
        </>
      }
    >
      <Field label="Case">
        {(props) => (
          <Select {...props} className="w-full" value={target} onChange={(event) => setTarget(event.target.value)}>
            <option value="">New case</option>
            {cases.map((one) => <option key={one.id} value={one.id}>{one.title}</option>)}
          </Select>
        )}
      </Field>
      {!target && (
        <>
          <Field label="Title">
            {(props) => <Input {...props} value={title} maxLength={300} onChange={(event) => setTitle(event.target.value)} />}
          </Field>
          <Field label="Assigned to">
            {(props) => (
              <Select {...props} className="w-full" value={assignee} onChange={(event) => setAssignee(event.target.value)}>
                <option value="">Nobody</option>
                {people.map((one) => <option key={one.id} value={one.id}>{one.email}</option>)}
              </Select>
            )}
          </Field>
        </>
      )}
    </Dialog>
  );
}
