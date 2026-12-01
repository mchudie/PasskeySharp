// Argon2 and child-process cold starts are resource intensive on shared CI runners.
// Explicit concurrent-writer tests still exercise their own controlled parallelism.
[assembly: Xunit.v3.Parallelization(MaxThreads = 2)]
