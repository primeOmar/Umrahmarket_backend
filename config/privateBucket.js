// Passports and agent verification documents. The main bucket is served
// publicly through r2.dev, so these need a bucket with no public access.
//
// Until CLOUDFLARE_R2_PRIVATE_BUCKET_NAME is set this is the existing bucket and
// nothing changes. Copy passports/ and documents/ across BEFORE setting it.
export const PRIVATE_BUCKET =
  process.env.CLOUDFLARE_R2_PRIVATE_BUCKET_NAME || process.env.CLOUDFLARE_R2_BUCKET_NAME;
