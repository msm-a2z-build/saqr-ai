"use client";

import { useCallback, useEffect, useState } from "react";

import { useShell } from "@/components/Shell";
import {
  ApiError,
  modelsState,
  refreshModels,
  saveChains,
  saveKey,
  type ModelsState,
  type Provider,
} from "@/lib/api";

const ROLES = ["work", "plan", "verify"] as const;
type Role = (typeof ROLES)[number];

export default function ModelsPage() {
  const { t } = useShell();
  const [state, setState] = useState<ModelsState | null>(null);
  const [selected, setSelected] = useState<string>("");
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const [chains, setChains] = useState<Record<Role, string[]>>({ work: [], plan: [], verify: [] });

  const load = useCallback(async () => {
    try {
      const payload = await modelsState();
      setState(payload);
      setChains({
        work: payload.chains.work ?? [],
        plan: payload.chains.plan ?? [],
        verify: payload.chains.verify ?? [],
      });
      if (!selected && payload.providers.length) {
        const ready = payload.providers.find((item) => item.has_key) ?? payload.providers[0];
        setSelected(ready.name);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "could not read the providers");
    }
  }, [selected]);

  useEffect(() => {
    void load();
  }, [load]);

  const provider: Provider | undefined = state?.providers.find((item) => item.name === selected);

  const storeKey = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!provider || !key.trim()) return;
    setBusy(true);
    setError("");
    setNote("");
    try {
      await saveKey(provider.name, key.trim());
      setKey("");
      setNote(t("models.key.save"));
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "the key was not saved");
    } finally {
      setBusy(false);
    }
  };

  const refresh = async () => {
    if (!provider) return;
    setBusy(true);
    setError("");
    try {
      await refreshModels(provider.name);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "the provider list did not refresh");
    } finally {
      setBusy(false);
    }
  };

  const move = (role: Role, index: number, delta: number) => {
    setChains((current) => {
      const list = [...current[role]];
      const target = index + delta;
      if (target < 0 || target >= list.length) return current;
      const [item] = list.splice(index, 1);
      list.splice(target, 0, item);
      return { ...current, [role]: list };
    });
  };

  const addTo = (role: Role, name: string) => {
    if (!name) return;
    setChains((current) =>
      current[role].includes(name) ? current : { ...current, [role]: [...current[role], name] },
    );
  };

  const persist = async () => {
    setBusy(true);
    setError("");
    setNote("");
    try {
      await saveChains(chains);
      setNote(t("models.chain.save"));
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "the order was not saved");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>{t("models.title")}</h1>
          <p>{t("page.models.sub")}</p>
        </div>
        <div className="actions">
          <span className="pill">{state?.providers.length ?? 0} providers</span>
        </div>
      </div>

      <div className="card">
        <h2 className="plain">{t("models.providers")}</h2>
        <div className="grid gap-2 md:grid-cols-2">
          {(state?.providers ?? []).map((item) => (
            <div
              key={item.name}
              className={"row-item " + (item.name === selected ? "on" : "")}
              onClick={() => setSelected(item.name)}
            >
              <span className="name">{item.name}</span>
              <span className="flex items-center gap-1.5">
                {item.relay ? (
                  <span className="pill" title={item.notes ?? ""}>
                    third-party relay
                  </span>
                ) : null}
                {item.free ? <span className="pill">free</span> : null}
                <span className={"pill " + (item.has_key ? "strong" : "")}>
                  {item.has_key ? `key …${item.last4 ?? ""}` : item.key_env ? t("models.nokey") : t("models.nokeyneeded")}
                </span>
              </span>
            </div>
          ))}
        </div>
        {state ? (
          <p className="hint">
            {t("models.secrets.present")} <span className="ltr">{state.secrets.path}</span>{" "}
            {t("models.secrets.tail")}
          </p>
        ) : null}
      </div>

      {provider ? (
        <div className="card">
          <div className="step">
            <span className="num">2</span>
            <p className="section-title">{t("models.key.step")}</p>
            <span style={{ flex: 1 }} />
          </div>
          {provider.key_env ? (
            <form onSubmit={storeKey}>
              <label htmlFor="key">
                {t("models.key")} <span className="ltr">{provider.name}</span>
              </label>
              <input
                id="key"
                type="password"
                value={key}
                onChange={(event) => setKey(event.target.value)}
                placeholder={t("models.key.placeholder")}
              />
              <button className="btn block" type="submit" disabled={busy || !key.trim()}>
                {t("models.key.save")}
              </button>
            </form>
          ) : (
            <p className="hint mt-0">{t("models.key.needless")}</p>
          )}

          <div className="mt-4">
            <div className="step">
              <span className="num">3</span>
              <p className="section-title">{t("models.model")}</p>
              <span className="flex-1" />
              <span className="pill ltr">{provider.source ?? "bundled"}</span>
              <button className="btn mini" onClick={refresh} disabled={busy}>
                {t("models.refresh")}
              </button>
            </div>
            <select defaultValue="" aria-label={t("models.model")}>
              {(provider.models.length ? provider.models : ["—"]).slice(0, 300).map((name) => (
                <option key={name} value={name}>
                  {name}
                </option>
              ))}
            </select>
            {provider.note ? <p className="hint">{provider.note}</p> : null}
            {provider.error ? (
              <div className="callout bad mono" style={{ marginTop: 10, wordBreak: "break-word" }}>
                {provider.error}
              </div>
            ) : null}
          </div>
        </div>
      ) : null}

      <div className="card">
        <h2 className="plain">{t("models.chain")}</h2>
        <p className="hint mt-0">{t("models.chain.lead")}</p>
        <div className="cols" style={{ gridTemplateColumns: "repeat(3, minmax(0, 1fr))" }}>
        {ROLES.map((role) => (
          <div key={role}>
            <div className="step">
              <span className="pill strong">{t(("models.role." + role) as "models.role.work")}</span>
              <span className="flex-1" />
              <select
                className="max-w-[190px]"
                value=""
                onChange={(event) => addTo(role, event.target.value)}
                aria-label={t("models.chain.add")}
              >
                <option value="">{t("models.chain.add")}</option>
                {(state?.providers ?? []).map((item) => (
                  <option key={item.name} value={item.name}>
                    {item.name}
                  </option>
                ))}
                {/* a second model of the same provider is its own entry, so "the next model" can
                    mean a model and not only the next provider */}
                {(state?.providers ?? [])
                  .filter((item) => item.models.length > 0)
                  .map((item) => (
                    <optgroup key={item.name} label={item.name + " · " + t("models.chain.models")}>
                      {item.models.slice(0, 60).map((model) => (
                        <option key={item.name + ":" + model} value={item.name + ":" + model}>
                          {model}
                        </option>
                      ))}
                    </optgroup>
                  ))}
              </select>
            </div>
            {chains[role].length === 0 ? (
              <p className="hint">—</p>
            ) : (
              chains[role].map((name, index) => (
                <div key={name} className="row-item cursor-default">
                  <span className="name">
                    {index + 1}. {name}
                  </span>
                  <span className="flex gap-1">
                    <button className="btn mini" onClick={() => move(role, index, -1)}>
                      ↑
                    </button>
                    <button className="btn mini" onClick={() => move(role, index, 1)}>
                      ↓
                    </button>
                    <button
                      className="btn mini"
                      onClick={() =>
                        setChains((current) => ({
                          ...current,
                          [role]: current[role].filter((entry) => entry !== name),
                        }))
                      }
                    >
                      ×
                    </button>
                  </span>
                </div>
              ))
            )}
          </div>
        ))}
        </div>
        <button className="btn ghost block" onClick={persist} disabled={busy}>
          {t("models.chain.save")}
        </button>
        {note ? <p className="ok">{note}</p> : null}
        {error ? <p className="err">{error}</p> : null}
      </div>
    </div>
  );
}
