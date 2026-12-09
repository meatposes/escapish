class_name Iso
extends RefCounted
## 2:1 isometric projection helpers. Cell space follows the world contract:
## +x runs down-right, +y runs down-left on screen, z is height in cells.
## "World px" = projected pixels at zoom 1, before the camera transform.

const TILE_W := 64.0
const TILE_H := 32.0
const Z_PX := 22.0  # screen px per height unit at zoom 1


static func to_world(cell: Vector2, z: float = 0.0) -> Vector2:
	return Vector2((cell.x - cell.y) * TILE_W * 0.5, (cell.x + cell.y) * TILE_H * 0.5 - z * Z_PX)


## Inverse of to_world on the z=0 ground plane.
static func to_cell(world: Vector2, z: float = 0.0) -> Vector2:
	var wy := world.y + z * Z_PX
	var a := world.x / (TILE_W * 0.5)  # x - y
	var b := wy / (TILE_H * 0.5)  # x + y
	return Vector2((a + b) * 0.5, (b - a) * 0.5)


## Unit screen direction for a compass facing (north = screen up).
static func facing_dir(facing: String) -> Vector2:
	match facing:
		"ne":
			return (to_world(Vector2(0, -1)) - to_world(Vector2.ZERO)).normalized()
		"nw":
			return (to_world(Vector2(-1, 0)) - to_world(Vector2.ZERO)).normalized()
		"sw":
			return (to_world(Vector2(0, 1)) - to_world(Vector2.ZERO)).normalized()
		_:
			return (to_world(Vector2(1, 0)) - to_world(Vector2.ZERO)).normalized()


## Painter's-order depth for a footprint (larger = nearer the viewer).
static func depth(x: float, y: float, w: float, h: float) -> float:
	return (x + w) + (y + h)


## Bounding rect (world px) of a cell rect at height range [z0, z1].
static func rect_bounds(r: Rect2, z0: float = 0.0, z1: float = 0.0) -> Rect2:
	var pts := [
		to_world(r.position, z0), to_world(r.position + Vector2(r.size.x, 0), z0),
		to_world(r.position + Vector2(0, r.size.y), z0), to_world(r.end, z0),
		to_world(r.position, z1),
	]
	var out := Rect2(pts[0], Vector2.ZERO)
	for p in pts:
		out = out.expand(p)
	return out
