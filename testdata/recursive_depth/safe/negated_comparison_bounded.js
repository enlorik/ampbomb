function walk(depth, maxDepth = 1000) {
    if (!(depth < maxDepth)) {
        return;
    }
    walk(depth + 1, maxDepth);
}
