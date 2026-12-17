# P4-MESH3D

Scope: `ui/src/wright_surfaces.hpp`, `ui/src/wright_surfaces.cpp`, this report only.

Changes: Mesh3D classification adds `.ply` and `.off`; new ASCII PLY and OFF parsers (fan triangulation, strict malformed rejection) sit alongside OBJ/STL. Viewport gains a glass gradient backdrop, major/minor utility grid and ground-plane cue, two-light shading with rim, smooth vertex-normal blending, backface darkening, deterministic 20000-triangle render cap, pan/zoom/double-click fit, orthographic toggle, grid toggle, Fit/Orbit buttons, HUD, scale bar, and XYZ gizmo. Load computes bbox, area, absolute signed volume, centroid, and quantized-edge watertight check, shown in readout and tooltip.

Preserved: existing public APIs, constructor, counts (craft_alpha.obj 8V/12F; turret_mount.stl 2F), negative OBJ indices, binary/ASCII STL detection, 32 MiB file cap, surface classification/labels/colors, other surfaces.

Static checks: balanced braces/parens/brackets, single definitions, no TODO/stub; no build/tests run. Risks: Qt6 compile behavior unverified until build; binary PLY rejected; smooth normals limited to rendered triangles.
