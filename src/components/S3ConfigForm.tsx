import { useState, type FormEvent } from "react";
import type { S3Config } from "../types";
import { S3_PROVIDER_OPTIONS, s3EndpointPreview } from "../lib/format";
import { Icon } from "./Icon";
import { Callout, btn, cx, inputClass } from "./ui";

export type S3ProviderValue = Exclude<S3Config["provider"], "google_drive">;

function initialProvider(config: S3Config | null): S3ProviderValue {
  if (
    config &&
    config.provider !== "google_drive" &&
    S3_PROVIDER_OPTIONS.some((option) => option.value === config.provider)
  ) {
    return config.provider as S3ProviderValue;
  }
  return "cloudflare_r2";
}

export function S3ConfigForm({
  initialConfig,
  hasStoredCredentials,
  busy,
  onSave,
}: {
  initialConfig: S3Config | null;
  hasStoredCredentials: boolean;
  busy: boolean;
  onSave: (
    config: S3Config,
    accessKeyId: string | null,
    secretAccessKey: string | null
  ) => Promise<boolean>;
}) {
  const [provider, setProvider] = useState<S3ProviderValue>(() =>
    initialProvider(initialConfig)
  );
  const [bucket, setBucket] = useState(initialConfig?.bucket ?? "");
  const [keyPrefix, setKeyPrefix] = useState(initialConfig?.key_prefix ?? "");
  const [region, setRegion] = useState(initialConfig?.region ?? "");
  const [accountId, setAccountId] = useState(initialConfig?.account_id ?? "");
  const [accessKeyId, setAccessKeyId] = useState("");
  const [secretAccessKey, setSecretAccessKey] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);

  const canKeepStored = hasStoredCredentials && initialConfig?.provider === provider;
  const isR2 = provider === "cloudflare_r2";

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setLocalError(null);
    if (!bucket.trim()) {
      setLocalError("Enter the bucket name.");
      return;
    }
    if (isR2 && !accountId.trim()) {
      setLocalError("Cloudflare R2 requires an account ID.");
      return;
    }
    if (!isR2 && !region.trim()) {
      setLocalError("Enter the service region, such as us-east-1 or us-west-004.");
      return;
    }
    const hasAccess = accessKeyId.trim().length > 0;
    const hasSecret = secretAccessKey.trim().length > 0;
    if (hasAccess !== hasSecret) {
      setLocalError("Enter both the access key ID and secret access key.");
      return;
    }
    if (!hasAccess && !canKeepStored) {
      setLocalError("Enter the S3 access key ID and secret access key.");
      return;
    }
    const config: S3Config = {
      provider,
      bucket: bucket.trim(),
      key_prefix: keyPrefix.trim(),
      region: isR2 ? "" : region.trim(),
      account_id: isR2 ? accountId.trim() : null,
    };
    const saved = await onSave(
      config,
      hasAccess ? accessKeyId.trim() : null,
      hasSecret ? secretAccessKey : null
    );
    if (saved) {
      setAccessKeyId("");
      setSecretAccessKey("");
    }
  }

  return (
    <form className="space-y-3" onSubmit={(event) => void handleSubmit(event)}>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="block space-y-1.5">
          <span className="block text-xs font-medium text-muted-foreground">Provider</span>
          <select
            className={inputClass}
            disabled={busy}
            onChange={(event) => setProvider(event.target.value as S3ProviderValue)}
            value={provider}
          >
            {S3_PROVIDER_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </label>
        <label className="block space-y-1.5">
          <span className="block text-xs font-medium text-muted-foreground">Bucket</span>
          <input
            className={inputClass}
            disabled={busy}
            onChange={(event) => setBucket(event.target.value)}
            placeholder="vault-sync-bucket"
            required
            value={bucket}
          />
        </label>
      </div>

      {isR2 ? (
        <label className="block space-y-1.5">
          <span className="block text-xs font-medium text-muted-foreground">
            Cloudflare account ID
          </span>
          <input
            className={cx(inputClass, "font-mono")}
            disabled={busy}
            onChange={(event) => setAccountId(event.target.value)}
            placeholder="32-character account ID"
            required
            value={accountId}
          />
        </label>
      ) : (
        <label className="block space-y-1.5">
          <span className="block text-xs font-medium text-muted-foreground">Region</span>
          <input
            className={cx(inputClass, "font-mono")}
            disabled={busy}
            onChange={(event) => setRegion(event.target.value)}
            placeholder={
              provider === "backblaze_b2"
                ? "us-west-004"
                : provider === "wasabi"
                  ? "us-east-2"
                  : "us-east-1"
            }
            required
            value={region}
          />
        </label>
      )}

      <label className="block space-y-1.5">
        <span className="block text-xs font-medium text-muted-foreground">
          Key prefix <span className="font-normal text-muted-foreground/75">(optional)</span>
        </span>
        <input
          className={cx(inputClass, "font-mono")}
          disabled={busy}
          onChange={(event) => setKeyPrefix(event.target.value)}
          placeholder="team/vault"
          value={keyPrefix}
        />
        <span className="block font-mono text-[10px] leading-relaxed text-muted-foreground/85">
          Endpoint: {s3EndpointPreview(provider, region, accountId)} · objects live under{" "}
          {keyPrefix.trim() ? `${keyPrefix.trim().replace(/^\/+|\/+$/g, "")}/` : ""}
          VaultSync/
        </span>
      </label>

      <div className="grid gap-3 sm:grid-cols-2">
        <label className="block space-y-1.5">
          <span className="block text-xs font-medium text-muted-foreground">
            Access key ID
          </span>
          <input
            autoComplete="off"
            className={cx(inputClass, "font-mono")}
            disabled={busy}
            onChange={(event) => setAccessKeyId(event.target.value)}
            placeholder={canKeepStored ? "Stored — leave blank to keep" : "Access key ID"}
            value={accessKeyId}
          />
        </label>
        <label className="block space-y-1.5">
          <span className="block text-xs font-medium text-muted-foreground">
            Secret access key
          </span>
          <input
            autoComplete="off"
            className={inputClass}
            disabled={busy}
            onChange={(event) => setSecretAccessKey(event.target.value)}
            placeholder={canKeepStored ? "Stored — leave blank to keep" : "Secret access key"}
            type="password"
            value={secretAccessKey}
          />
        </label>
      </div>

      <Callout icon="info" tone="neutral">
        Saving tests list access to this bucket before storing anything. Keys stay in the
        operating system credential store and are never returned to this interface. Changing
        the active provider clears local sync state and resets remote mappings so files
        re-upload to the new provider.
      </Callout>

      {localError && (
        <Callout icon="alert" tone="danger">
          {localError}
        </Callout>
      )}

      <button className={btn.primary} disabled={busy} type="submit">
        <Icon name={busy ? "refresh" : "cloud"} className={busy ? "spin-slow" : undefined} size={16} />
        {busy ? "Testing connection…" : "Test connection & save"}
      </button>
    </form>
  );
}
