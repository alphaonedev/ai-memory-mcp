variable "campaign" {
  type    = string
  default = "do-v100"
}
variable "image" {
  type    = string
  default = "ubuntu-24-04-x64"
}
variable "ssh_key_fingerprint" {
  type    = string
}
variable "ssh_source_addresses" {
  type    = list(string)
  default = []
}
variable "federation_port" {
  type    = number
  default = 9077
}
variable "harness_source_addresses" {
  type    = list(string)
  default = []
}
variable "pg_port" {
  type    = number
  default = 5432
}
variable "nodes" {
  type = map(object({
    role   = string
    region = string
    size   = string
  }))
  default = {
    # --- region 1: nyc1 (US-East) ---
    "do-v100-peer-nyc1-01"  = { role = "peer",  region = "nyc1", size = "s-4vcpu-8gb" }
    "do-v100-peer-nyc1-02"  = { role = "peer",  region = "nyc1", size = "s-4vcpu-8gb" }
    "do-v100-peer-nyc1-03"  = { role = "peer",  region = "nyc1", size = "s-4vcpu-8gb" }
    "do-v100-pg-nyc1-01"    = { role = "pg",    region = "nyc1", size = "s-4vcpu-8gb" }
    "do-v100-agent-nyc1-01" = { role = "agent", region = "nyc1", size = "s-2vcpu-4gb" }
    # --- region 2: ams3 (EU) ---
    "do-v100-peer-ams3-01"  = { role = "peer",  region = "ams3", size = "s-4vcpu-8gb" }
    "do-v100-peer-ams3-02"  = { role = "peer",  region = "ams3", size = "s-4vcpu-8gb" }
    "do-v100-peer-ams3-03"  = { role = "peer",  region = "ams3", size = "s-4vcpu-8gb" }
    "do-v100-pg-ams3-01"    = { role = "pg",    region = "ams3", size = "s-4vcpu-8gb" }
    "do-v100-agent-ams3-01" = { role = "agent", region = "ams3", size = "s-2vcpu-4gb" }
    # --- region 3: sgp1 (Asia-SE) ---
    "do-v100-peer-sgp1-01"  = { role = "peer",  region = "sgp1", size = "s-4vcpu-8gb" }
    "do-v100-peer-sgp1-02"  = { role = "peer",  region = "sgp1", size = "s-4vcpu-8gb" }
    "do-v100-peer-sgp1-03"  = { role = "peer",  region = "sgp1", size = "s-4vcpu-8gb" }
    "do-v100-pg-sgp1-01"    = { role = "pg",    region = "sgp1", size = "s-4vcpu-8gb" }
    "do-v100-agent-sgp1-01" = { role = "agent", region = "sgp1", size = "s-2vcpu-4gb" }
  }
}
