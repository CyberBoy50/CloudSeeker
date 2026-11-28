# Deliberately insecure Terraform snippet — for CloudSeeker plan-text demos.
# Authorized use only — audit only environments you own or have written
# permission to audit.
resource "digitalocean_firewall" "web" {
  name = "web-firewall"

  inbound_rule {
    protocol         = "tcp"
    port_range       = "22"
    source_addresses = ["0.0.0.0/0"]
  }

  inbound_rule {
    protocol         = "tcp"
    port_range       = "80"
    source_addresses = ["0.0.0.0/0"]
  }
}

resource "digitalocean_spaces_bucket" "state" {
  name   = "my-state-bucket"
  region = "tor1"
  acl    = "public-read"
}
