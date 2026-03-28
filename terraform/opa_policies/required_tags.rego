# OPA Policy: Required Resource Tags
# Enforces that all AWS resources have mandatory cost, security,
# and governance tags required for NIST CM-8 (Information System Component Inventory)
# and UK Government Cloud Security Principles.

package aws.required_tags

import future.keywords.in

# Required tags for all resources
required_tags := {
    "Environment",
    "Project",
    "ManagedBy",
    "Classification",
    "CostCentre",
    "Team",
}

# Allowed values for Classification tag
allowed_classifications := {"OFFICIAL", "OFFICIAL-SENSITIVE", "SECRET"}

# Allowed values for Environment tag
allowed_environments := {"production", "staging", "development"}

# DENY: Missing required tags
deny[msg] {
    resource := input.resource
    missing := required_tags - object.keys(resource.tags)
    count(missing) > 0
    msg := sprintf(
        "Resource '%s' (%s) is missing required tags: %v",
        [resource.name, resource.type, missing]
    )
}

# DENY: Invalid Classification tag value
deny[msg] {
    resource := input.resource
    classification := resource.tags["Classification"]
    not classification in allowed_classifications
    msg := sprintf(
        "Resource '%s' has invalid Classification tag value '%s'. Allowed values: %v",
        [resource.name, classification, allowed_classifications]
    )
}

# DENY: Invalid Environment tag value
deny[msg] {
    resource := input.resource
    env := resource.tags["Environment"]
    not env in allowed_environments
    msg := sprintf(
        "Resource '%s' has invalid Environment tag value '%s'. Allowed values: %v",
        [resource.name, env, allowed_environments]
    )
}

# DENY: ManagedBy must be terraform or helm
deny[msg] {
    resource := input.resource
    managed_by := resource.tags["ManagedBy"]
    not managed_by in {"terraform", "helm", "argocd"}
    msg := sprintf(
        "Resource '%s' ManagedBy tag value '%s' is not allowed. Use terraform, helm, or argocd.",
        [resource.name, managed_by]
    )
}

# WARN: CostCentre should follow pattern DEPT-TEAM-NNN
warn[msg] {
    resource := input.resource
    cost_centre := resource.tags["CostCentre"]
    not regex.match(`^[A-Z]+-[A-Z]+-\d{3}$`, cost_centre)
    msg := sprintf(
        "Resource '%s' CostCentre tag '%s' does not follow expected pattern DEPT-TEAM-NNN",
        [resource.name, cost_centre]
    )
}
