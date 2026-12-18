"""
MANTA Physics Engine — Julia core

Physics formulation layer:
- Rigid body dynamics with quaternion orientation
- Contact manifold generation & reduction
- Joint constraints (revolute, prismatic, fixed, ball)
- Friction cone approximation (pyramid)
- Constraint Jacobian construction
- Delegates numerical solving to Fortran numerics
- FFI for Python/Rust bridges
"""

module MantaPhysics

using LinearAlgebra, SparseArrays, Libdl

# ──────────────────────────────────────────────────────────────
# Types
# ──────────────────────────────────────────────────────────────

struct Quaternion
    w::Float64
    x::Float64
    y::Float64
    z::Float64
end

function Base.:*(q::Quaternion, v::Vector{Float64})
    # Rotate vector by quaternion (q*v*q^-1)
    qw, qx, qy, qz = q.w, q.x, q.y, q.z
    vx, vy, vz = v
    return [
        (1-2*(qy^2+qz^2))*vx + 2*(qx*qy-qz*qw)*vy + 2*(qx*qz+qy*qw)*vz,
        2*(qx*qy+qz*qw)*vx + (1-2*(qx^2+qz^2))*vy + 2*(qy*qz-qx*qw)*vz,
        2*(qx*qz-qy*qw)*vx + 2*(qy*qz+qx*qw)*vy + (1-2*(qx^2+qy^2))*vz,
    ]
end

quat_identity() = Quaternion(1.0, 0.0, 0.0, 0.0)
quat_norm(q::Quaternion) = sqrt(q.w^2 + q.x^2 + q.y^2 + q.z^2)
quat_normalize(q::Quaternion) = Quaternion(q.w, q.x, q.y, q.z) / quat_norm(q)

mutable struct RigidBody
    id::Int
    mass::Float64
    inv_mass::Float64
    inertia::Matrix{Float64}
    inv_inertia::Matrix{Float64}
    position::Vector{Float64}
    orientation::Quaternion
    velocity::Vector{Float64}
    ang_velocity::Vector{Float64}
    force::Vector{Float64}
    torque::Vector{Float64}
    radius::Float64
    half_size::Vector{Float64}
    shape::Symbol  # :sphere, :box, :compound
    restitution::Float64
    friction::Float64
    sleeping::Bool
    sleep_time::Float64
end

function RigidBody(id::Int; mass::Float64=1.0, shape::Symbol=:sphere,
                    radius::Float64=0.5, half_size::Vector{Float64}=ones(3),
                    restitution::Float64=0.0, friction::Float64=0.5)
    inv_m = mass > 0 ? 1.0/mass : 0.0
    if shape == :sphere
        I_mat = 0.4 * mass * radius^2 * Matrix{Float64}(I, 3, 3)
    else
        I_mat = zeros(3, 3)
        I_mat[1,1] = mass/12 * (half_size[2]^2 + half_size[3]^2)
        I_mat[2,2] = mass/12 * (half_size[1]^2 + half_size[3]^2)
        I_mat[3,3] = mass/12 * (half_size[1]^2 + half_size[2]^2)
    end
    inv_I = mass > 0 ? inv(I_mat) : zeros(3, 3)
    return RigidBody(id, mass, inv_m, I_mat, inv_I,
                     zeros(3), quat_identity(), zeros(3), zeros(3),
                     zeros(3), zeros(3), radius, half_size, shape,
                     restitution, friction, false, 0.0)
end

# Factory for FFI — positional args only (PyCall compatible)
function make_body(id::Int, mass::Float64, shape_str::String,
                   radius::Float64, half_size::Vector{Float64},
                   restitution::Float64, friction::Float64)
    RigidBody(id; mass=mass, shape=Symbol(shape_str), radius=radius,
              half_size=half_size, restitution=restitution, friction=friction)
end

struct ContactResult
    a_id::Int
    b_id::Int
    depth::Float64
    nx::Float64
    ny::Float64
    nz::Float64
end

struct ContactPoint
    a_id::Int
    b_id::Int
    point::Vector{Float64}
    normal::Vector{Float64}
    tangent::Vector{Float64}
    depth::Float64
    friction::Float64
    restitution::Float64
end

struct JointConstraint
    a_id::Int
    b_id::Int
    anchor_a::Vector{Float64}
    anchor_b::Vector{Float64}
    axis::Vector{Float64}
    joint_type::Symbol  # :fixed, :revolute, :prismatic, :ball
    lower_limit::Float64
    upper_limit::Float64
end

# ──────────────────────────────────────────────────────────────
# Physics World
# ──────────────────────────────────────────────────────────────

mutable struct PhysicsWorld
    bodies::Vector{RigidBody}
    contacts::Vector{ContactPoint}
    joints::Vector{JointConstraint}
    gravity::Vector{Float64}
    cell_size::Float64
    grid_size::Int
    spatial::Dict{Tuple{Int,Int}, Vector{Int}}
    broad_phase_pairs::Vector{Tuple{Int,Int}}
    sleep_threshold::Float64
end

PhysicsWorld(gravity::Float64=-9.81, cell_size::Float64=1.0, grid_size::Int=128) =
    PhysicsWorld(RigidBody[], ContactPoint[], JointConstraint[],
                 [0.0, gravity, 0.0], cell_size, grid_size,
                 Dict(), Tuple{Int,Int}[], 0.01)

# ──────────────────────────────────────────────────────────────
# FFI-friendly wrappers (no `!` suffix — PyCall can't expose those)
# ──────────────────────────────────────────────────────────────

function add_body_f(w::PhysicsWorld, body::RigidBody)
    add_body!(w, body)
end

function step_f(w::PhysicsWorld, dt::Float64)
    step!(w, dt)
end

function positions_f(w::PhysicsWorld)
    Dict(b.id => (b.position[1], b.position[2], b.position[3]) for b in w.bodies)
end

function velocities_f(w::PhysicsWorld)
    Dict(b.id => (b.velocity[1], b.velocity[2], b.velocity[3]) for b in w.bodies)
end

function contacts_f(w::PhysicsWorld)
    w.contacts
end

function contacts_result(w::PhysicsWorld)
    [ContactResult(c.a_id, c.b_id, c.depth, c.normal[1], c.normal[2], c.normal[3])
     for c in w.contacts]
end

# ──────────────────────────────────────────────────────────────
# Body management
# ──────────────────────────────────────────────────────────────

function add_body!(w::PhysicsWorld, body::RigidBody)
    push!(w.bodies, body)
    update_spatial!(w, body)
    return body
end

function remove_body!(w::PhysicsWorld, id::Int)
    filter!(b -> b.id != id, w.bodies)
    for (k, v) in w.spatial
        filter!(x -> x != id, v)
    end
end

function get_body(w::PhysicsWorld, id::Int)::Union{RigidBody,Nothing}
    idx = findfirst(b -> b.id == id, w.bodies)
    return idx !== nothing ? w.bodies[idx] : nothing
end

function set_velocity!(w::PhysicsWorld, id::Int, vx::Float64, vy::Float64, vz::Float64)
    body = get_body(w, id)
    if body !== nothing
        body.velocity = [vx, vy, vz]
        body.sleeping = false
        body.sleep_time = 0.0
    end
end

# ──────────────────────────────────────────────────────────────
# Spatial hashing
# ──────────────────────────────────────────────────────────────

function to_cell(w::PhysicsWorld, x::Float64, y::Float64)::Tuple{Int,Int}
    cx = mod(Int(floor(x / w.cell_size)), w.grid_size)
    cy = mod(Int(floor(y / w.cell_size)), w.grid_size)
    return (cx, cy)
end

function update_spatial!(w::PhysicsWorld, body::RigidBody)
    cell = to_cell(w, body.position[1], body.position[2])
    if !haskey(w.spatial, cell)
        w.spatial[cell] = Int[]
    end
    if !(body.id in w.spatial[cell])
        push!(w.spatial[cell], body.id)
    end
end

function rebuild_spatial!(w::PhysicsWorld)
    empty!(w.spatial)
    for body in w.bodies
        cell = to_cell(w, body.position[1], body.position[2])
        if !haskey(w.spatial, cell)
            w.spatial[cell] = Int[]
        end
        push!(w.spatial[cell], body.id)
    end
end

# ──────────────────────────────────────────────────────────────
# Collision detection
# ──────────────────────────────────────────────────────────────

function detect_collisions!(w::PhysicsWorld)
    empty!(w.contacts)
    empty!(w.broad_phase_pairs)

    checked = Set{Tuple{Int,Int}}()

    # Check each body's cell AND its 8 neighbors
    for body in w.bodies
        cx, cy = to_cell(w, body.position[1], body.position[2])
        # 9-cell neighborhood (center + 8 adjacent)
        for dx in -1:1, dy in -1:1
            nc = (mod(cx + dx, w.grid_size), mod(cy + dy, w.grid_size))
            if !haskey(w.spatial, nc); continue; end
            for other_id in w.spatial[nc]
                other_id == body.id && continue
                pair = body.id < other_id ? (body.id, other_id) : (other_id, body.id)
                pair in checked && continue
                push!(checked, pair)

                other = get_body(w, other_id)
                other === nothing && continue
                push!(w.broad_phase_pairs, pair)
                contacts = test_collision(body, other)
                for c in contacts
                    push!(w.contacts, c)
                end
            end
        end
    end
end

function test_collision(a::RigidBody, b::RigidBody)::Vector{ContactPoint}
    if a.shape == :sphere && b.shape == :sphere
        return test_sphere_sphere(a, b)
    elseif a.shape == :box && b.shape == :box
        return test_box_box(a, b)
    elseif a.shape == :sphere && b.shape == :box
        return test_sphere_box(a, b)
    elseif a.shape == :box && b.shape == :sphere
        return map(c -> ContactPoint(c.b_id, c.a_id, c.point, -c.normal, -c.tangent, c.depth, c.friction, c.restitution), test_sphere_box(b, a))
    end
    return ContactPoint[]
end

function test_sphere_sphere(a::RigidBody, b::RigidBody)::Vector{ContactPoint}
    dx = b.position .- a.position
    dist_sq = sum(dx .^ 2)
    radius_sum = a.radius + b.radius

    if dist_sq < radius_sum^2 && dist_sq > 1e-6
        dist = sqrt(dist_sq)
        normal = dx ./ dist
        point = a.position .+ normal .* (a.radius - 0.5 * (radius_sum - dist))
        tangent = ortho_vector(normal)
        return [ContactPoint(a.id, b.id, point, normal, tangent,
                            radius_sum - dist, (a.friction + b.friction)/2,
                            max(a.restitution, b.restitution))]
    end
    return ContactPoint[]
end

function test_box_box(a::RigidBody, b::RigidBody)::Vector{ContactPoint}
    ax1 = a.position[1] - a.half_size[1]; ax2 = a.position[1] + a.half_size[1]
    ay1 = a.position[2] - a.half_size[2]; ay2 = a.position[2] + a.half_size[2]
    bx1 = b.position[1] - b.half_size[1]; bx2 = b.position[1] + b.half_size[1]
    by1 = b.position[2] - b.half_size[2]; by2 = b.position[2] + b.half_size[2]

    if ax1 < bx2 && ax2 > bx1 && ay1 < by2 && ay2 > by1
        overlap_x = min(ax2 - bx1, bx2 - ax1)
        overlap_y = min(ay2 - by1, by2 - ay1)

        if overlap_x < overlap_y
            normal = [a.position[1] < b.position[1] ? 1.0 : -1.0, 0.0, 0.0]
            point = [(ax2 + bx1)/2, (ay1 + ay2 + by1 + by2)/4, 0.0]
        else
            normal = [0.0, a.position[2] < b.position[2] ? 1.0 : -1.0, 0.0]
            point = [(ax1 + ax2 + bx1 + bx2)/4, (ay2 + by1)/2, 0.0]
        end
        tangent = ortho_vector(normal)
        depth = overlap_x < overlap_y ? overlap_x : overlap_y
        return [ContactPoint(a.id, b.id, point, normal, tangent,
                            depth, (a.friction + b.friction)/2,
                            max(a.restitution, b.restitution))]
    end
    return ContactPoint[]
end

function test_sphere_box(s::RigidBody, b::RigidBody)::Vector{ContactPoint}
    cx = clamp(s.position[1], b.position[1] - b.half_size[1], b.position[1] + b.half_size[1])
    cy = clamp(s.position[2], b.position[2] - b.half_size[2], b.position[2] + b.half_size[2])
    cz = clamp(s.position[3], b.position[3] - b.half_size[3], b.position[3] + b.half_size[3])

    dx = s.position[1] - cx
    dy = s.position[2] - cy
    dz = s.position[3] - cz
    dist_sq = dx^2 + dy^2 + dz^2

    if dist_sq < s.radius^2 && dist_sq > 1e-6
        dist = sqrt(dist_sq)
        normal = [dx, dy, dz] ./ dist
        point = [cx, cy, cz]
        tangent = ortho_vector(normal)
        return [ContactPoint(s.id, b.id, point, normal, tangent,
                            s.radius - dist, (s.friction + b.friction)/2,
                            max(s.restitution, b.restitution))]
    elseif dist_sq <= 1e-6
        normal = [1.0, 0.0, 0.0]
        point = [cx, cy, cz]
        tangent = [0.0, 1.0, 0.0]
        return [ContactPoint(s.id, b.id, point, normal, tangent,
                            s.radius, (s.friction + b.friction)/2,
                            max(s.restitution, b.restitution))]
    end
    return ContactPoint[]
end

ortho_vector(v::Vector{Float64}) = begin
    if abs(v[1]) < abs(v[2]) && abs(v[1]) < abs(v[3])
        return normalize(cross(v, [1.0, 0.0, 0.0]))
    elseif abs(v[2]) < abs(v[3])
        return normalize(cross(v, [0.0, 1.0, 0.0]))
    else
        return normalize(cross(v, [0.0, 0.0, 1.0]))
    end
end

# ──────────────────────────────────────────────────────────────
# Joint constraints
# ──────────────────────────────────────────────────────────────

function add_joint!(w::PhysicsWorld, joint::JointConstraint)
    push!(w.joints, joint)
end

function joint_error(w::PhysicsWorld, joint::JointConstraint)::Float64
    a = get_body(w, joint.a_id)
    b = get_body(w, joint.b_id)
    a === nothing && return 0.0
    b === nothing && return 0.0

    pa = a.position + a.orientation * joint.anchor_a
    pb = b.position + b.orientation * joint.anchor_b
    return norm(pa - pb)
end

# ──────────────────────────────────────────────────────────────
# Physics step
# ──────────────────────────────────────────────────────────────

function step!(w::PhysicsWorld, dt::Float64)
    if dt <= 0; return; end

    # 1. Clear forces
    for body in w.bodies
        body.force .= 0.0
        body.torque .= 0.0
    end

    # 2. Apply gravity
    for body in w.bodies
        if body.mass > 0
            body.force .+= body.mass .* w.gravity
        end
    end

    # 3. Integrate forces → velocities
    for body in w.bodies
        if body.mass > 0
            body.velocity .+= body.inv_mass .* body.force .* dt
            # Angular integration (simplified)
            body.ang_velocity .+= body.inv_inertia * body.torque * dt
        end
    end

    # 4. Collision detection
    detect_collisions!(w)

    # 5. Contact resolution (delegates to Fortran)
    resolve_contacts!(w, dt)

    # 6. Joint constraint resolution
    resolve_joints!(w, dt)

    # 7. Integrate velocities → positions
    for body in w.bodies
        if body.mass > 0
            body.position .+= body.velocity .* dt
            # Orientation integration (simplified)
            body.sleep_time = norm(body.velocity) + norm(body.ang_velocity)
            if body.sleep_time < w.sleep_threshold
                body.sleeping = true
            else
                body.sleeping = false
            end
        end
    end

    # 8. Rebuild spatial
    rebuild_spatial!(w)
end

function resolve_contacts!(w::PhysicsWorld, dt::Float64)
    if isempty(w.contacts); return; end

    # Build arrays for Fortran solver
    n = length(w.contacts)
    nb = length(w.bodies)
    body_map = Dict(b.id => i for (i, b) in enumerate(w.bodies))

    inv_mass = zeros(nb)
    vel = zeros(nb, 3)
    ang_vel = zeros(nb, 3)
    pos = zeros(nb, 3)

    for (i, body) in enumerate(w.bodies)
        inv_mass[i] = body.inv_mass
        vel[i, :] = body.velocity
        ang_vel[i, :] = body.ang_velocity
        pos[i, :] = body.position
    end

    # Filter out contacts referencing removed bodies
    filter!(w.contacts) do c
        haskey(body_map, c.a_id) && haskey(body_map, c.b_id)
    end
    if isempty(w.contacts); return; end

    # 1-based indices for Fortran (Julia and Fortran both use 1-based)
    contact_a = Int32[body_map[c.a_id] for c in w.contacts]
    contact_b = Int32[body_map[c.b_id] for c in w.contacts]
    cn_x = [c.normal[1] for c in w.contacts]
    cn_y = [c.normal[2] for c in w.contacts]
    cn_z = [c.normal[3] for c in w.contacts]
    depths = [c.depth for c in w.contacts]
    frictions = [c.friction for c in w.contacts]
    restitutions = [c.restitution for c in w.contacts]
    ct_x = [c.tangent[1] for c in w.contacts]
    ct_y = [c.tangent[2] for c in w.contacts]
    ct_z = [c.tangent[3] for c in w.contacts]

    # Call Fortran solver
    solve_contacts(n, nb, inv_mass, vel, ang_vel, pos,
                   contact_a, contact_b, cn_x, cn_y, cn_z,
                   depths, frictions, restitutions, ct_x, ct_y, ct_z,
                   w.gravity..., dt)

    # Write back
    for (i, body) in enumerate(w.bodies)
        body.velocity = vel[i, :]
        body.ang_velocity = ang_vel[i, :]
        body.position = pos[i, :]
    end
end

function resolve_joints!(w::PhysicsWorld, dt::Float64)
    for joint in w.joints
        err = joint_error(w, joint)
        if err > 1e-6
            a = get_body(w, joint.a_id)
            b = get_body(w, joint.b_id)
            a === nothing && continue
            b === nothing && continue

            pa = a.position + a.orientation * joint.anchor_a
            pb = b.position + b.orientation * joint.anchor_b
            diff = pb - pa

            # Positional correction: move bodies toward each other
            total_inv = a.inv_mass + b.inv_mass
            if total_inv > 1e-10
                correction = diff / total_inv * 0.5
                a.position -= correction * a.inv_mass / total_inv
                b.position += correction * b.inv_mass / total_inv
            end
        end
    end
end

# ──────────────────────────────────────────────────────────────
# Fortran bridge (ccall)
# ──────────────────────────────────────────────────────────────

const FORTRAN_LIB_PATH = Ref{Union{String,Nothing}}(nothing)

function set_fortran_lib(path::String)
    FORTRAN_LIB_PATH[] = path
end

function solve_contacts(n_contacts, n_bodies, inv_mass, vel, ang_vel, pos,
                        contact_a, contact_b, cn_x, cn_y, cn_z,
                        depths, frictions, restitutions, ct_x, ct_y, ct_z,
                        gx, gy, gz, dt)

    lib = FORTRAN_LIB_PATH[]
    if lib === nothing || !isfile(lib)
        # Fallback: simple impulse resolution
        @debug "Fortran lib not found at $lib — using Julia fallback"
        return simple_resolve(n_contacts, n_bodies, inv_mass, vel, pos,
                              contact_a, contact_b, cn_x, cn_y, cn_z,
                              depths, frictions, restitutions, dt)
    end

    lib_handle = try
        Libdl.dlopen(lib)
    catch e
        @warn "Failed to load Fortran lib: $e — using Julia fallback"
        return simple_resolve(n_contacts, n_bodies, inv_mass, vel, pos,
                              contact_a, contact_b, cn_x, cn_y, cn_z,
                              depths, frictions, restitutions, dt)
    end
    sym = Libdl.dlsym(lib_handle, "manta_solve_contacts")

    # Convert to C-compatible arrays
    inv_mass_c = convert(Vector{Float64}, inv_mass)
    vel_c = convert(Matrix{Float64}, vel)
    ang_vel_c = convert(Matrix{Float64}, ang_vel)
    pos_c = convert(Matrix{Float64}, pos)
    ca_c = convert(Vector{Int32}, contact_a)
    cb_c = convert(Vector{Int32}, contact_b)

    try
        ccall(sym, Cvoid,
              (Cint, Cint, Ptr{Float64}, Ptr{Float64}, Ptr{Float64}, Ptr{Float64}, Ptr{Float64},
               Ptr{Int32}, Ptr{Int32}, Ptr{Float64}, Ptr{Float64}, Ptr{Float64},
               Ptr{Float64}, Ptr{Float64}, Ptr{Float64}, Ptr{Float64}, Ptr{Float64}, Ptr{Float64},
               Float64, Float64, Float64, Float64),
              n_contacts, n_bodies,
              inv_mass_c, zeros(Float64, n_bodies * 3),
              vel_c, ang_vel_c, pos_c,
              ca_c, cb_c, cn_x, cn_y, cn_z,
              depths, frictions, restitutions,
              ct_x, ct_y, ct_z,
              gx, gy, gz, dt)
    catch e
        @warn "Fortran ccall failed: $e — positions unchanged"
        # vel, ang_vel, pos are not modified on failure
    finally
        Libdl.dlclose(lib_handle)
    end

    # Write back (arrays are modified in place by Fortran)
    vel .= vel_c
    ang_vel .= ang_vel_c
    pos .= pos_c
end

# Simple fallback resolver (no Fortran)
function simple_resolve(n, nb, inv_mass, vel, pos, ca, cb, cnx, cny, cnz, depths, fric, rest, dt)
    for i in 1:n
        a = ca[i]; b = cb[i]
        va = vel[a, :]; vb = vel[b, :]
        rel = vb - va
        n_dot = [cnx[i], cny[i], cnz[i]]
        vn = dot(rel, n_dot)
        if vn < 0
            j = -(1 + rest[i]) * vn / (inv_mass[a] + inv_mass[b] + 1e-10)
            j = max(j, 0)
            vel[a, :] -= j * inv_mass[a] * n_dot
            vel[b, :] += j * inv_mass[b] * n_dot
        end
    end
    for i in 1:nb
        if inv_mass[i] > 0
            pos[i, :] += vel[i, :] * dt
        end
    end
end

# ──────────────────────────────────────────────────────────────
# Stats & diagnostics
# ──────────────────────────────────────────────────────────────

function world_stats(w::PhysicsWorld)::Dict{String,Any}
    n_sleeping = count(b -> b.sleeping, w.bodies)
    n_contacts = length(w.contacts)
    n_joints = length(w.joints)
    n_pairs = length(w.broad_phase_pairs)
    return Dict(
        "bodies" => length(w.bodies),
        "sleeping" => n_sleeping,
        "contacts" => n_contacts,
        "joints" => n_joints,
        "broad_phase_pairs" => n_pairs,
        "fortran_active" => FORTRAN_LIB_PATH[] !== nothing && isfile(FORTRAN_LIB_PATH[]),
    )
end

end  # module MantaPhysics
