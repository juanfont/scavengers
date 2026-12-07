// User & Session Types
export interface User {
  id: string
  email: string
  name: string
  is_admin: boolean
  display_name: string
  profile_pic_url: string
  last_login?: string
  created_at: string
  modified_at: string
}

export interface SessionResponse {
  authenticated: boolean
  user?: User
  reason?: string
  impersonation?: ImpersonationState
}

// Admin Mode Types
export interface AdminModeState {
  enabled: boolean
  since: string
  reason: string
  ip_address: string
}

export interface AdminModeStatusResponse {
  is_admin: boolean
  admin_mode?: AdminModeState
}

export interface AdminModeEnableRequest {
  reason: string
}

export interface AdminModeEnableResponse {
  message: string
  state?: AdminModeState
}

export interface AdminModeDisableResponse {
  message: string
}

// Impersonation Types
export interface ImpersonationState {
  enabled: boolean
  since: string
  reason: string
  target_user_id: string
  target_user_email: string
  target_user_name: string
  original_admin_id: string
  ip_address: string
}

export interface ImpersonationStartRequest {
  target_user_id: string
  reason: string
}

export interface ImpersonationStartResponse {
  message: string
  impersonation: ImpersonationState
}

export interface ImpersonationStopResponse {
  message: string
}

export interface ImpersonationStatusResponse {
  active: boolean
  impersonation?: ImpersonationState
}

// Audit Logs
export interface AuditLog {
  id: number
  timestamp: string
  actor_user_id?: string | null
  actor_name: string
  action: string
  resource_type: string
  resource_id: string
  changes?: Record<string, unknown>
  ip_address?: string | null
  user_agent?: string | null
}

export interface AuditLogFilters {
  actor_user_id?: string
  action?: string
  resource_type?: string
  resource_id?: string
  search?: string
  start_time?: string
  end_time?: string
  limit?: number
  offset?: number
}

// User Management (admin). Alias for now; extend with admin-visible fields as needed.
export type UserManagement = User

export interface UserStats {
  total_users: number
  admin_users: number
  active_users_30d: number
  active_users_7d: number
  active_users_24h: number
  new_users_30d: number
  new_users_7d: number
  inactive_users: number
}

export interface UpdateUserRequest {
  is_admin?: boolean
  name?: string
  active?: boolean
}

// Audit Log Stats
export interface AuditLogStats {
  total_entries: number
  entries_today: number
  unique_actions: number
  top_actions?: string[]
  top_resource_types?: string[]
}

// Tasks
export interface TaskResponse {
  success: boolean
  task_id: string
  queue: string
  message?: string
  count?: number
}

// Notifications
export interface Notification {
  id: string
  user_id: string
  type: string
  priority: "urgent" | "warning" | "info" | "success"
  title: string
  message: string
  link?: string
  metadata?: Record<string, unknown>
  read_at?: string
  created_at: string
}

// Machines. state and node_name are those of the newest install, empty before
// the machine has joined.
export interface Machine {
  id: string
  owner_email: string
  class: string
  // Empty when the machine has no team. It lends nothing then.
  team: string
  created_at: string
  retired_at?: string
  state: "" | "pending" | "active" | "retired"
  node_name: string
  // admin_hold is set while an admin holds the machine, admin_note says why.
  admin_hold: boolean
  admin_note: string
  // desired_version is the scav version an admin asked the machine to run,
  // empty when none was asked for.
  desired_version: string
  // The rest comes with the machine list, from the controller's last pass.
  // phase is the agent's last reported phase, empty without a report.
  phase?: string
  holds?: string[]
  last_report?: string | null
  lending?: boolean
  // lending_reason says why the machine does not lend, empty while it does.
  lending_reason?: string
}

export interface CreateMachineResponse {
  machine: Machine
  // Shown once. The server keeps only its hash.
  token: string
}
