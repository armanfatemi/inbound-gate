These payloads follow the shapes in GitLab's webhook documentation
(https://docs.gitlab.com/user/project/integrations/webhook_events/, GitLab 19.x)
and the code that builds them (`lib/gitlab/hook_data` and
`lib/gitlab/data_builder` in https://gitlab.com/gitlab-org/gitlab). The code
was used where the documentation's examples leave keys out, such as
`updated_by_id` on notes. Every id, name and text is invented; none was
captured from a GitLab instance.

`note.issue.edited` is worth a look: after an edit, `user` is still the note's
author, and only `updated_by_id` says who changed the text.
