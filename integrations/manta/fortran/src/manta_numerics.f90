! MANTA Physics Numerical Core — Fortran
!
! High-performance numerical engine for constraint resolution:
! - Linear system solver (conjugate gradient)
! - Jacobian assembly for contact constraints
! - Impulse accumulation (sequential impulse solver)
! - Matrix-matrix / matrix-vector operations (BLAS-level)
! - Contact manifold reduction
!
! FFI: C-compatible interface for Rust/Python bridges

module manta_numerics
    implicit none
    integer, parameter :: dp = selected_real_kind(15, 307)
    integer, parameter :: MAX_CONSTRAINTS = 4096
    integer, parameter :: MAX_BODIES = 2048
    integer, parameter :: MAX_CONTACTS = 8192
    integer, parameter :: MAX_ITER = 50

contains

! ──────────────────────────────────────────────────────────────
! Matrix-vector multiply: y = A*x  (dense, column-major)
! ──────────────────────────────────────────────────────────────
subroutine mat_vec(n, m, A, x, y)
    integer, intent(in) :: n, m
    real(dp), intent(in) :: A(n,m), x(m)
    real(dp), intent(out) :: y(n)
    integer :: i
    y = 0.0_dp
    do i = 1, n
        y(i) = dot_product(A(i,:), x)
    end do
end subroutine mat_vec

! ──────────────────────────────────────────────────────────────
! Conjugate Gradient solver: A*x = b
! Returns x, iterations used, and convergence status
! ──────────────────────────────────────────────────────────────
subroutine cg_solve(n, A, b, x, tol, max_iter, iters, converged)
    integer, intent(in) :: n, max_iter
    real(dp), intent(in) :: A(n,n), b(n), tol
    real(dp), intent(out) :: x(n)
    integer, intent(out) :: iters
    logical, intent(out) :: converged

    real(dp) :: r(n), p(n), Ap(n)
    real(dp) :: rs_old, rs_new, alpha, pap
    real(dp) :: bnrm2
    integer :: k

    if (n <= 0 .or. max_iter <= 0) then
        iters = 0
        converged = .false.
        return
    end if

    x = 0.0_dp
    r = b
    p = r
    rs_old = dot_product(r, r)
    bnrm2 = sqrt(dot_product(b, b))
    if (bnrm2 < 1.0d-15) bnrm2 = 1.0_dp
    converged = .false.

    do k = 1, min(max_iter, MAX_ITER)
        if (rs_old < 1.0d-30) then
            converged = .true.
            iters = k - 1
            return
        end if
        call mat_vec(n, n, A, p, Ap)
        pap = dot_product(p, Ap)
        if (abs(pap) < 1.0d-15) then
            ! A is singular or near-singular, exit early
            converged = .false.
            iters = k
            return
        end if
        alpha = rs_old / pap
        x = x + alpha * p
        r = r - alpha * Ap
        rs_new = dot_product(r, r)
        if (sqrt(rs_new) / bnrm2 < tol) then
            converged = .true.
            iters = k
            return
        end if
        p = r + (rs_new / rs_old) * p
        rs_old = rs_new
    end do
    iters = min(max_iter, MAX_ITER)
end subroutine cg_solve

! ──────────────────────────────────────────────────────────────
! Sequential Impulse Solver for contact constraints
!
! For each contact:
!   1. Compute relative velocity at contact point
!   2. Compute normal/tangent impulse
!   3. Accumulate impulses (clamp to friction cone)
!   4. Apply accumulated impulse to bodies
!
! Input: contact data, body states
! Output: updated velocities
! ──────────────────────────────────────────────────────────────
subroutine sequential_impulses(n_contacts, n_bodies, &
        body_mass, body_inv_mass, body_vel, body_ang_vel, &
        body_pos, body_inv_inertia, &
        contact_a, contact_b, &
        contact_normal, contact_depth, contact_friction, &
        contact_restitution, contact_tangent, &
        accum_normal, accum_tangent, &
        gravity, dt)

    integer, intent(in) :: n_contacts, n_bodies
    real(dp), intent(in) :: dt
    real(dp), intent(in) :: body_mass(MAX_BODIES)
    real(dp), intent(in) :: body_inv_mass(MAX_BODIES)
    real(dp), intent(inout) :: body_vel(MAX_BODIES, 3)
    real(dp), intent(inout) :: body_ang_vel(MAX_BODIES, 3)
    real(dp), intent(inout) :: body_pos(MAX_BODIES, 3)
    real(dp), intent(in) :: body_inv_inertia(MAX_BODIES, 3)
    integer, intent(in) :: contact_a(MAX_CONTACTS)
    integer, intent(in) :: contact_b(MAX_CONTACTS)
    real(dp), intent(in) :: contact_normal(MAX_CONTACTS, 3)
    real(dp), intent(in) :: contact_depth(MAX_CONTACTS)
    real(dp), intent(in) :: contact_friction(MAX_CONTACTS)
    real(dp), intent(in) :: contact_restitution(MAX_CONTACTS)
    real(dp), intent(in) :: contact_tangent(MAX_CONTACTS, 3)
    real(dp), intent(inout) :: accum_normal(MAX_CONTACTS)
    real(dp), intent(inout) :: accum_tangent(MAX_CONTACTS)
    real(dp), intent(in) :: gravity(3)

    integer :: i, a, b, iter, nb, nc
    real(dp) :: rel_vel(3), vel_along_n, vel_along_t
    real(dp) :: inv_mass_sum, normal_impulse, tangent_impulse
    real(dp) :: max_friction, old_n, old_t, delta_n, delta_t, bias
    real(dp) :: rest_bias(MAX_CONTACTS)

    nb = min(max(n_bodies, 0), MAX_BODIES)
    nc = min(max(n_contacts, 0), MAX_CONTACTS)
    if (nb <= 0 .or. nc <= 0 .or. dt <= 0.0_dp) return

    ! Precompute per-contact restitution target from pre-solver approaching velocity.
    ! Gravity and position integration belong to the outer time-stepper (MantaPhysics.jl),
    ! so this constraint solver modifies velocities purely via incremental contact impulses.
    do i = 1, nc
        a = contact_a(i)
        b = contact_b(i)
        if (a < 1 .or. a > nb .or. b < 1 .or. b > nb) then
            rest_bias(i) = 0.0_dp
            cycle
        end if
        rel_vel = body_vel(b, :) - body_vel(a, :)
        vel_along_n = dot_product(rel_vel, contact_normal(i, :))
        if (vel_along_n < 0.0_dp) then
            rest_bias(i) = contact_restitution(i) * vel_along_n
        else
            rest_bias(i) = 0.0_dp
        end if
    end do

    ! Solve contacts iteratively with projected Gauss-Seidel (Sequential Impulses)
    do iter = 1, MAX_ITER
        do i = 1, nc
            a = contact_a(i)
            b = contact_b(i)
            if (a < 1 .or. a > nb .or. b < 1 .or. b > nb) cycle

            inv_mass_sum = body_inv_mass(a) + body_inv_mass(b)
            if (inv_mass_sum < 1.0d-10) cycle

            ! Normal impulse (clamped >= 0, applied via incremental delta)
            rel_vel = body_vel(b, :) - body_vel(a, :)
            vel_along_n = dot_product(rel_vel, contact_normal(i, :))
            bias = 0.0_dp
            if (dt > 1.0d-12 .and. contact_depth(i) > 0.0_dp) then
                bias = 0.2_dp * contact_depth(i) / dt
            end if

            normal_impulse = (-(vel_along_n + rest_bias(i)) + bias) / inv_mass_sum
            old_n = accum_normal(i)
            accum_normal(i) = max(old_n + normal_impulse, 0.0_dp)
            delta_n = accum_normal(i) - old_n

            body_vel(a, :) = body_vel(a, :) - delta_n * body_inv_mass(a) * contact_normal(i, :)
            body_vel(b, :) = body_vel(b, :) + delta_n * body_inv_mass(b) * contact_normal(i, :)

            ! Tangent (friction) impulse using updated relative velocity (clamped to Coulomb cone)
            rel_vel = body_vel(b, :) - body_vel(a, :)
            vel_along_t = dot_product(rel_vel, contact_tangent(i, :))
            tangent_impulse = -vel_along_t / inv_mass_sum

            old_t = accum_tangent(i)
            max_friction = contact_friction(i) * accum_normal(i)
            accum_tangent(i) = max(-max_friction, min(max_friction, old_t + tangent_impulse))
            delta_t = accum_tangent(i) - old_t

            body_vel(a, :) = body_vel(a, :) - delta_t * body_inv_mass(a) * contact_tangent(i, :)
            body_vel(b, :) = body_vel(b, :) + delta_t * body_inv_mass(b) * contact_tangent(i, :)
        end do
    end do

end subroutine sequential_impulses

! ──────────────────────────────────────────────────────────────
! Build Jacobian matrix for constraint system
! J[i, j] = d(constraint_i) / d(body_j_velocity)
! Used for constraint-based solvers (LCP, PGS)
! ──────────────────────────────────────────────────────────────
subroutine build_jacobian(n_constraints, n_bodies, &
        constraint_normal, body_a, body_b, J)
    integer, intent(in) :: n_constraints, n_bodies
    real(dp), intent(in) :: constraint_normal(MAX_CONSTRAINTS, 3)
    integer, intent(in) :: body_a(MAX_CONSTRAINTS), body_b(MAX_CONSTRAINTS)
    real(dp), intent(out) :: J(MAX_CONSTRAINTS, MAX_BODIES*3)

    integer :: i, a, b, idx, nc, nb

    J = 0.0_dp
    nc = min(max(n_constraints, 0), MAX_CONSTRAINTS)
    nb = min(max(n_bodies, 0), MAX_BODIES)
    do i = 1, nc
        a = body_a(i)
        b = body_b(i)
        if (a >= 1 .and. a <= nb) then
            ! For body a: -normal
            idx = (a - 1) * 3
            J(i, idx+1) = -constraint_normal(i, 1)
            J(i, idx+2) = -constraint_normal(i, 2)
            J(i, idx+3) = -constraint_normal(i, 3)
        end if
        if (b >= 1 .and. b <= nb) then
            ! For body b: +normal
            idx = (b - 1) * 3
            J(i, idx+1) = constraint_normal(i, 1)
            J(i, idx+2) = constraint_normal(i, 2)
            J(i, idx+3) = constraint_normal(i, 3)
        end if
    end do
end subroutine build_jacobian

! ──────────────────────────────────────────────────────────────
! Contact manifold reduction
! Takes a set of contact points and reduces to 4 representative points
! (clustering by distance, keeping deepest penetration)
! ──────────────────────────────────────────────────────────────
subroutine reduce_manifold(n_in, points_in, depths_in, &
        n_out, points_out, depths_out)
    integer, intent(in) :: n_in
    real(dp), intent(in) :: points_in(MAX_CONTACTS, 3)
    real(dp), intent(in) :: depths_in(MAX_CONTACTS)
    integer, intent(out) :: n_out
    real(dp), intent(out) :: points_out(4, 3)
    real(dp), intent(out) :: depths_out(4)

    integer :: i, j, k, selected(4), n_sel, n_valid, best_idx
    real(dp) :: best_depth, best_dist, d_min, d_k
    logical :: used(MAX_CONTACTS)

    points_out = 0.0_dp
    depths_out = 0.0_dp
    selected = 0
    n_valid = min(max(n_in, 0), MAX_CONTACTS)
    if (n_valid <= 0) then
        n_out = 0
        return
    end if

    used(1:n_valid) = .false.

    ! First: deepest contact
    best_idx = 1
    best_depth = depths_in(1)
    do i = 2, n_valid
        if (depths_in(i) > best_depth) then
            best_depth = depths_in(i)
            best_idx = i
        end if
    end do
    selected(1) = best_idx
    used(best_idx) = .true.
    n_sel = min(n_valid, 4)

    ! Others: furthest from already selected points
    do j = 2, n_sel
        best_dist = -1.0_dp
        best_idx = 0
        do i = 1, n_valid
            if (used(i)) cycle
            d_min = huge(1.0_dp)
            do k = 1, j - 1
                d_k = sqrt(sum((points_in(i, :) - points_in(selected(k), :))**2))
                if (d_k < d_min) d_min = d_k
            end do
            if (d_min > best_dist) then
                best_dist = d_min
                best_idx = i
            end if
        end do
        if (best_idx == 0) then
            n_sel = j - 1
            exit
        end if
        selected(j) = best_idx
        used(best_idx) = .true.
    end do

    ! Output
    n_out = n_sel
    do i = 1, n_sel
        points_out(i, :) = points_in(selected(i), :)
        depths_out(i) = depths_in(selected(i))
    end do

end subroutine reduce_manifold

! ──────────────────────────────────────────────────────────────
! C-compatible FFI wrappers
! ──────────────────────────────────────────────────────────────

! Solve linear system A*x = b via CG
subroutine c_cg_solve(n, A, b, x, tol, max_iter, iters_out, converged_out) bind(c, name="manta_cg_solve")
    use iso_c_binding
    integer(c_int), value :: n
    real(c_double), intent(in) :: A(n,n), b(n)
    real(c_double), intent(out) :: x(n)
    real(c_double), value :: tol
    integer(c_int), value :: max_iter
    integer(c_int), intent(out) :: iters_out, converged_out
    real(dp), allocatable :: A_dp(:,:), b_dp(:), x_dp(:)
    integer :: iters
    logical :: conv

    if (n <= 0 .or. max_iter <= 0) then
        iters_out = 0
        converged_out = 0
        return
    end if

    allocate(A_dp(n,n)); A_dp = A
    allocate(b_dp(n)); b_dp = b
    allocate(x_dp(n))

    call cg_solve(n, A_dp, b_dp, x_dp, tol, max_iter, iters, conv)

    x = x_dp
    iters_out = iters
    if (conv) then
        converged_out = 1
    else
        converged_out = 0
    end if
end subroutine c_cg_solve

! Run sequential impulse solver
subroutine c_sequential_impulses(n_contacts, n_bodies, &
        body_inv_mass, body_inv_inertia, &
        body_vel, body_ang_vel, body_pos, &
        contact_a, contact_b, contact_nx, contact_ny, contact_nz, &
        contact_depth, contact_friction, contact_restitution, &
        contact_tx, contact_ty, contact_tz, &
        gravity_x, gravity_y, gravity_z, dt) bind(c, name="manta_solve_contacts")
    use iso_c_binding
    integer(c_int), value :: n_contacts, n_bodies
    real(c_double) :: body_inv_mass(*)
    real(c_double) :: body_inv_inertia(n_bodies, 3)
    real(c_double) :: body_vel(n_bodies, 3)
    real(c_double) :: body_ang_vel(n_bodies, 3)
    real(c_double) :: body_pos(n_bodies, 3)
    integer(c_int) :: contact_a(*)
    integer(c_int) :: contact_b(*)
    real(c_double) :: contact_nx(*), contact_ny(*), contact_nz(*)
    real(c_double) :: contact_depth(*)
    real(c_double) :: contact_friction(*)
    real(c_double) :: contact_restitution(*)
    real(c_double) :: contact_tx(*), contact_ty(*), contact_tz(*)
    real(c_double), value :: gravity_x, gravity_y, gravity_z, dt

    real(dp) :: bm(MAX_BODIES), bim(MAX_BODIES), bv(MAX_BODIES,3), bav(MAX_BODIES,3)
    real(dp) :: bp(MAX_BODIES,3), bii(MAX_BODIES,3), cn(MAX_CONTACTS,3), cd(MAX_CONTACTS)
    real(dp) :: cf(MAX_CONTACTS), cr(MAX_CONTACTS), ct(MAX_CONTACTS,3)
    real(dp) :: grav(3), an(MAX_CONTACTS), at(MAX_CONTACTS)
    integer :: ca(MAX_CONTACTS), cb(MAX_CONTACTS)
    integer :: i, nb, nc

    if (n_bodies <= 0 .or. n_contacts <= 0 .or. dt <= 0.0_dp) return

    nb = min(n_bodies, MAX_BODIES)
    nc = min(n_contacts, MAX_CONTACTS)

    ! Convert C arrays to Fortran arrays with strict capacity bounds
    bim(1:nb) = body_inv_mass(1:nb)
    do i = 1, nb
        if (bim(i) > 0.0_dp) then
            bm(i) = 1.0_dp / bim(i)
        else
            bm(i) = 0.0_dp
        end if
    end do
    bii(1:nb, 1:3) = body_inv_inertia(1:nb, 1:3)
    bv(1:nb, 1:3) = body_vel(1:nb, 1:3)
    bav(1:nb, 1:3) = body_ang_vel(1:nb, 1:3)
    bp(1:nb, 1:3) = body_pos(1:nb, 1:3)

    do i = 1, nc
        ca(i) = contact_a(i)
        cb(i) = contact_b(i)
        cn(i,1) = contact_nx(i); cn(i,2) = contact_ny(i); cn(i,3) = contact_nz(i)
        ct(i,1) = contact_tx(i); ct(i,2) = contact_ty(i); ct(i,3) = contact_tz(i)
        cd(i) = contact_depth(i)
        cf(i) = contact_friction(i)
        cr(i) = contact_restitution(i)
        an(i) = 0.0_dp; at(i) = 0.0_dp
    end do
    grav = [gravity_x, gravity_y, gravity_z]

    call sequential_impulses(nc, nb, bm, bim, bv, bav, bp, &
        bii, ca, cb, cn, cd, cf, cr, ct, an, at, grav, dt)

    ! Write back
    body_vel(1:nb, 1:3) = bv(1:nb, 1:3)
    body_ang_vel(1:nb, 1:3) = bav(1:nb, 1:3)
    body_pos(1:nb, 1:3) = bp(1:nb, 1:3)
end subroutine c_sequential_impulses

end module manta_numerics
