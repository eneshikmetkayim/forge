using System;

namespace ManagedHello
{
    public static class Program
    {
        public static int Add(int a, int b)
        {
            return a + b;
        }

        public static int SumUpTo(int n)
        {
            int total = 0;
            int i = 1;
            while (i <= n)
            {
                total = Add(total, i);
                i = i + 1;
            }
            return total;
        }

        public static int Factorial(int n)
        {
            if (n <= 1)
            {
                return 1;
            }
            return n * Factorial(n - 1);
        }

        public static string BuildGreeting(string target)
        {
            return "Hello from " + target;
        }

        public static int Main(string[] args)
        {
            string greeting = BuildGreeting("ForgeCLR!");
            Console.WriteLine(greeting);

            int sum10 = SumUpTo(10);
            Console.Write("Sum(1..10) = ");
            Console.WriteLine(sum10);

            int fact5 = Factorial(5);
            Console.Write("Factorial(5) = ");
            Console.WriteLine(fact5);

            if (sum10 == 55 && fact5 == 120)
            {
                Console.WriteLine("Status: OK");
                return 0;
            }

            Console.WriteLine("Status: MISMATCH");
            return 1;
        }
    }
}
