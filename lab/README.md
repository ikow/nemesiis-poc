# Lab scope

This repository does not build or download a vulnerable image. The previous
Compose definition mixed Windows and Linux containers, depended on a mutable
framework image, and could not prove that the resulting `System.Web.dll` build
was affected.

For validation, use an isolated Windows snapshot that you own, record its OS
build and `System.Web.dll` file versions, and compare them with the applicable
Microsoft advisory row before and after updating. Do not expose the lab to the
internet. The active marker checker must be the only probe used against it.
