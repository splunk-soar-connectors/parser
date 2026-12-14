**Unreleased**

* Migrated Parser to the Splunk SOAR SDK and added a `test connectivity` action to verify the app can run on SOAR.
* When `extract ioc` partially fails, the result reports the target container, confirmed artifact counts, and error details. The action summary now also reports `artifacts_created` and, for email, `attachments_uploaded`.
* Added an option to return indicators from raw text as action data without creating a container or saving artifacts.
* **Breaking change for playbooks.** When present, the `Received` header in `extract ioc` action data is now always a list, even for an email with one `Received` header. To select individual hops, update `action_result.data.*.Received` to `action_result.data.*.Received.*`.
