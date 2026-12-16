# The agent register

Who answers for each agent, what it is for, and when it is reviewed next.

For each agent: who owns it, what it is for, its business unit, the data it handles, its risk level and
when to review it next.

| Risk level | Review every |
|---|---|
| `low` | year |
| `medium` | 6 months |
| `high` | 3 months |
| `critical` | month |

The owner has to be a person with an account. **Overview** counts agents without an owner. When a review
is overdue there is a `GH-07.review_overdue` detection, of severity info. Integrations that subscribe to
`register` get a weekly list of agents without an owner.
