# Edge Pipeline Impact Check for Splunk

**Download:** [edge_pipeline_impact_check_for_splunk-1.0.0.tgz](https://github.com/zmour/edge_pipeline_impact_check_for_splunk/releases/latest)

![Overview, with demo data](.github/overview.png)

Before you apply an Edge Processor or Ingest Processor pipeline: which detections, dashboards and data models would break, and which fields nobody reads.

- Version: 1.0.0
- Author: Ali Zemour (ali.zemour@gmail.com)

## Install

Install it on the search head where your detections and dashboards are. Nothing to set. Open "Check a change", type a source type and fields, or paste the SPL2 of a pipeline.

## The command

    | makeresults | eval sourcetype="my:sourcetype", fields="a,b" | edgeimpact
    | makeresults | eval sourcetype="my:sourcetype", spl2="| from $source | fields - a | into $destination" | edgeimpact

Modes: check (default), summary, usage. The command uses the rights of the user and only reads: saved searches, dashboards, data models, macros, props and transforms.

## Limits

- It reads text: a field built by a macro argument or by a subsearch can be missed.
- Field rules set by source:: or host:: are not read.
- Objects that your role cannot see are not checked.

## Third-party content

- Splunk SDK for Python (Apache 2.0), in lib/splunklib
- three.js (MIT), see LICENSES/three.txt

## License

Apache-2.0. Bundled libraries keep their own license.

## Release notes 1.0.1

- Fixed: the bundled Python libraries now work with both Python 3.9 and Python 3.13. Version 1.0.0 failed to start on Python 3.9.

## Screenshots

The values are samples.

![Overview](.github/screenshots/1_overview.png)

![Unused](.github/screenshots/2_unused.png)

![Watch](.github/screenshots/3_watch.png)

![Guide](.github/screenshots/4_guide.png)
