**Unreleased**

* Migrated Parser to the Splunk SOAR SDK and added a `test connectivity` action to verify the app can run on SOAR.
* When `extract ioc` partially fails, the result reports the target container, confirmed artifact counts, and error details. The action summary now also reports `artifacts_created` and, for email, `attachments_uploaded`.
