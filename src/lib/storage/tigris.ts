/**
 * Tigris (S3-compatible) object storage client. Used for merchant-uploaded
 * store logos, tracked through the existing `file_assets` table and
 * `merchants.logo_asset_id` column.
 */

import {
  DeleteObjectCommand,
  GetObjectCommand,
  NoSuchKey,
  PutObjectCommand,
  S3Client,
} from "@aws-sdk/client-s3";

export { ALLOWED_LOGO_CONTENT_TYPES } from "./logo-policy";

export const LOGO_MAX_BYTES = 5 * 1024 * 1024;

interface TigrisConfig {
  bucketName: string;
  client: S3Client;
}

let cachedConfig: TigrisConfig | undefined;

/**
 * Lazily builds and caches the Tigris/S3 client and bucket name.
 *
 * Deferred rather than read at module load so `next build`'s page-data
 * collection phase (which imports every route module, including this one
 * transitively, without a real runtime environment) does not require Tigris
 * credentials to be present. Configuration is validated once, on first
 * actual use at request time.
 *
 * Throws:
 * - `Error` when any required Tigris environment variable is missing.
 */
function getTigrisConfig(): TigrisConfig {
  if (cachedConfig) {
    return cachedConfig;
  }

  const endpoint = process.env.AWS_ENDPOINT_URL_S3?.trim();
  const bucketName = process.env.TIGRIS_BUCKET_NAME?.trim();
  const accessKeyId = process.env.AWS_ACCESS_KEY_ID?.trim();
  const secretAccessKey = process.env.AWS_SECRET_ACCESS_KEY?.trim();

  if (!endpoint || !bucketName || !accessKeyId || !secretAccessKey) {
    throw new Error(
      "Tigris object storage is not configured. Set AWS_ENDPOINT_URL_S3, TIGRIS_BUCKET_NAME, AWS_ACCESS_KEY_ID, and AWS_SECRET_ACCESS_KEY.",
    );
  }

  cachedConfig = {
    bucketName,
    client: new S3Client({
      region: process.env.AWS_REGION?.trim() || "auto",
      endpoint,
      credentials: {
        accessKeyId,
        secretAccessKey,
      },
    }),
  };

  return cachedConfig;
}

/**
 * Returns the configured Tigris bucket name, validating configuration on
 * first use.
 */
export function getTigrisBucketName(): string {
  return getTigrisConfig().bucketName;
}

/**
 * Uploads an object to the configured bucket under the given key.
 *
 * Parameters:
 * - key: Storage path, persisted verbatim in `file_assets.storage_path`.
 * - buffer: Raw file bytes.
 * - contentType: MIME type stored alongside the object.
 */
export async function uploadObject(params: {
  buffer: Buffer;
  contentType: string;
  key: string;
}): Promise<void> {
  const { bucketName, client } = getTigrisConfig();

  await client.send(
    new PutObjectCommand({
      Body: params.buffer,
      Bucket: bucketName,
      CacheControl: "public, max-age=31536000, immutable",
      ContentType: params.contentType,
      Key: params.key,
    }),
  );
}

/**
 * Deletes an object from the configured bucket.
 *
 * Parameters:
 * - key: Storage path of the object to remove.
 *
 * Returns:
 * - Resolves after the storage provider acknowledges deletion.
 *
 * Throws:
 * - The provider error when deletion cannot be completed; callers decide
 *   whether the operation can safely continue without cleanup.
 */
export async function deleteObject(params: { key: string }): Promise<void> {
  const { bucketName, client } = getTigrisConfig();

  await client.send(
    new DeleteObjectCommand({
      Bucket: bucketName,
      Key: params.key,
    }),
  );
}

/**
 * Fetches a previously uploaded object for streaming back through an app
 * route.
 *
 * Returns:
 * - Object bytes and content type when the key exists in the bucket.
 * - `null` when the key doesn't exist (or the credentials lack list
 *   permission on the bucket, which Tigris also reports as a 403/404).
 */
export async function getObject(params: {
  key: string;
}): Promise<{ buffer: Uint8Array; contentType: string } | null> {
  const { bucketName, client } = getTigrisConfig();

  try {
    const object = await client.send(
      new GetObjectCommand({
        Bucket: bucketName,
        Key: params.key,
      }),
    );

    if (!object.Body) {
      return null;
    }

    return {
      buffer: await object.Body.transformToByteArray(),
      contentType: object.ContentType ?? "application/octet-stream",
    };
  } catch (error) {
    if (error instanceof NoSuchKey) {
      return null;
    }

    const statusCode = (error as { $metadata?: { httpStatusCode?: number } })
      ?.$metadata?.httpStatusCode;

    if (statusCode === 403 || statusCode === 404) {
      return null;
    }

    throw error;
  }
}
