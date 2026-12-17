export interface HealthInfo {
  status: string;
  service: string;
  go_version: string;
  pqc_tls: string;
  pqc_backup: string;
  signup_enabled: boolean;
  edge_protected: boolean;
}

export interface User {
  id: string;
  email: string;
  name: string;
  role: string;
  created_at: string;
}

export interface Environment {
  id: string;
  project_id: string;
  slug: string;
  name: string;
  sort_order: number;
}

export interface Project {
  id: string;
  slug: string;
  name: string;
  description: string;
  created_by: string;
  created_at: string;
  environments: Environment[];
  secret_count: number;
}

export interface SecretItem {
  id: string;
  project_id: string;
  env_slug: string;
  key_name: string;
  value: string;
  current_version: number;
  comment: string;
  updated_at: string;
}

export interface SecretVersion {
  id: string;
  version: number;
  value: string;
  comment: string;
  created_by: string;
  created_at: string;
}

export interface ServiceToken {
  id: string;
  project_id: string;
  env_slug: string;
  name: string;
  token_prefix: string;
  scopes: string;
  expires_at: string | null;
  last_used_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface AuditLog {
  id: string;
  project_id: string;
  actor_type: string;
  actor_label: string;
  action: string;
  target: string;
  ip_address: string;
  details: string;
  created_at: string;
}

export interface HybridKeypair {
  public_key: string;
  secret_key: string;
  algorithm: string;
}

export interface PQBackupEnvelope {
  project_id: string;
  env: string;
  aad: string;
  envelope: {
    version: number;
    algorithm: string;
    ephemeral_x25519_pub: string;
    mlkem768_ciphertext: string;
    salt: string;
    nonce: string;
    ciphertext: string;
  };
}
